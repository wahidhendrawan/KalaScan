# 🛡️ KalaScan

[![CI](https://github.com/wahidhendrawan/KalaScan/actions/workflows/ci.yml/badge.svg)](https://github.com/wahidhendrawan/KalaScan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wahidhendrawan/KalaScan?sort=semver)](https://github.com/wahidhendrawan/KalaScan/releases/latest)
[![License](https://img.shields.io/github/license/wahidhendrawan/KalaScan)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/wahidhendrawan/KalaScan/badge)](https://scorecard.dev/viewer/?uri=github.com/wahidhendrawan/KalaScan)
![rust](https://img.shields.io/badge/rust-1.95+-orange?logo=rust)
![docker](https://img.shields.io/badge/docker-ready-2496ED?logo=docker)

**Website and documentation:** <https://wahidhendrawan.github.io/KalaScan/>

**Security & Malware Scanner for Git Repositories and IDE Extensions** (VS Code, Open VSX, JetBrains, Chrome CRX) — detects malicious code, token stealers, supply chain attacks, and known CVEs using high-speed Rust RegEx rules, YARA rules engine, Shannon entropy analysis, deep static binary triage, recursive deobfuscation, safe static emulation, TTP/ATT&CK coverage mapping, opt-in Docker sandboxing, and optional AI deep audit.

## Features

### Core Scanning
- **116 built-in RegEx rules + 208 secret patterns (opt-in `--secrets`) + YARA** (3 built-in rules and 2 GuardDog rules) across threat categories: exfiltration, sensitive data access, obfuscation, ransomware, supply chain, and IDE malware
- **Rust Speed** — compiled binary, multi-threaded WalkDir scanner, zero-copy regex matching
- **Safe by Design** — clones repos read-only via `git clone --depth 1`, never executes untrusted code, auto-cleanup with RAII temp dirs
- **File coverage** — the RegEx rules run on code and script files (`.py .pyw .js .ts .mts .cts .jsx .tsx .mjs .cjs .sh .bat .cmd .ps1 .psm1 .vbs .php .java .kt .rb .go .rs .lua .pl .cs .swift .groovy .gradle`), on `package.json`, `setup.py`, `manifest.json`, `plugin.xml`, `Dockerfile`, `Makefile` and `Justfile`, and on `.yml`/`.yaml` for the exfiltration, network, supply-chain and secret rules only; YARA runs on every file. In a package, a file that runs is read as code whatever its name: what `main`, `bin` and `exports` name, a file an install script hands to an interpreter (`"postinstall": "node install.txt"`), and an extensionless file a relative `require` loads. In a checkout scanned in place, minified or vendored files (`*.min.js`, `*bundle*.js`, `vendor/`, `dist/`, `node_modules/`) get YARA only

### Multi-Ecosystem Extension Scanning
- **Multi-Source Ingestion** — scan local packages via drag-and-drop file upload (`.vsix`, `.zip`, `.jar`, `.crx`), or scan remote extensions directly by entering an ID or marketplace URL:
  - **VS Code**: Visual Studio Marketplace URLs and `publisher.extension-name` identifiers
  - **Open VSX**: Open-source registry URLs (`open-vsx.org/extension/<namespace>/<name>`)
  - **JetBrains**: IntelliJ / PyCharm / WebStorm plugin archives (`.jar`, `.zip`)
  - **Chrome / Browser**: Extension packages (`.crx`, `.zip`) with `manifest.json` permission checks
  - **npm / PyPI / crates.io**: registry packages by name — `npm:express`, `npm:@scope/name@1.2.3`, `pypi:requests==2.31.0` (the wheel with the sdist's `setup.py` beside it, or the sdist when there is no wheel), `crates:serde@1.0.203`
  - **Package files on disk** (CLI): `kalascan scan ./pkg-1.0.0.tgz`, `./pkg-1.0.tar.gz`, `./pkg-1.0-py3-none-any.whl` — what `npm pack` writes, an sdist or a wheel, unpacked like the registry's download (the content says whether it is a gzipped tarball or a zip, not the name)
- **Safe Unpacking** — automated extraction with zip-slip path traversal guards; `.tgz` / `.tar.gz` drop symlinks and `../` entries under the same size limits, which count the size a PAX record gives an entry and bound the decompressed stream as a whole, and the archive's file modes are not kept. `extension/` is the scan root only for a VSIX (an `extension.vsixmanifest` at the root and nothing else beside the two): in a wheel or JAR with such a directory everything is scanned. A registry target or marketplace id is never read from a local file of the same name (a file needs a path, `./x.zip`), and whatever an archive ships at `.sdist` is moved to `shipped-sdist-0` and scanned as package code. Manifests (`package.json`, `requirements.txt`, `Cargo.lock`, `PKG-INFO`) are read only as regular files inside the scanned tree, 8 MiB at most
- **Bundled `node_modules/` is scanned** — in a VSIX/CRX it is shipped, executed code
- **IDE Malware Rules**:
  - VS Code session token theft (`getSession`), clipboard harvesting (`clipboard.readText`), unauthorized workspace file access (`findFiles`), wildcard startup activations (`*`, `onStartupFinished`)
  - JetBrains dynamic class loading (`URLClassLoader`, `DexClassLoader`), process execution (`ProcessBuilder`, `Runtime.getRuntime().exec`), reflection tampering (`Method.invoke`, `Field.setAccessible`), raw sockets
  - Browser extension dangerous permissions (`<all_urls>`, `webRequestBlocking`, `debugger`, `nativeMessaging`), script injection (`chrome.tabs.executeScript`), keystroke loggers, cookie theft

### YARA Rules Engine (`yara-x`)
- Built-in pure-Rust YARA rule compilation for generic reverse shells, crypto drainers, and Discord webhook stealers
- Support for loading custom user YARA rules from a directory via `--yara-dir <PATH>`; `include "x.meta"` resolves against that directory, rules may test the external variable `ecosystem` (`npm`, `pypi`, `extension`, or empty), and `meta: path_include = "*.py,*/setup.py"` limits a rule to matching files (GuardDog's conventions, so its rule sets load as they are)
- Two of [GuardDog](https://github.com/DataDog/guarddog)'s rules ship in the binary (Apache-2.0, see [`rules/yara/guarddog`](rules/yara/guarddog/README.md)): `chr()`-built code passed to `exec`/`eval`, and code that publishes itself to npm/PyPI with a stolen token
- YARA runs on every file as raw bytes (binaries, `.node`, `.wasm`, `.pyc`, …), not only scripts; prose docs (`.md`, `.txt`, `.rst`) are skipped
- Files are read up to 4 MiB; a larger script file is read with long whitespace runs collapsed, then its first 3 MiB and last 1 MiB are scanned (bundlers append, and so does code added to a bundle), and it is reported as `Oversized File (partially scanned)`; 1 MiB or more of such padding in a script is `Code Hidden Behind Whitespace Padding`. Non-UTF-8 bytes no longer make a file unreadable
- A report lists at most 20 findings of one rule in one file, then one `Repeated Finding (further hits not listed)` with the count, and about 100,000 findings per scan; chains are computed from every hit first, and the score does not change. A scan with `--baseline` lists all of them

### Deep Static Binary Triage (v1.3)
- **Binary Metadata** — detects PE, ELF, Mach-O, Java class, WebAssembly, archives, and scripts; extracts SHA-256, architecture, bitness, entrypoint, sections, and imports
- **Packer & Entropy Detection** — identifies UPX, ASPack, MPRESS, Themida, VMProtect, Enigma, and high-entropy/encrypted executable sections
- **Deep artifact parsing** (under `--deep-triage`) — .NET PE metadata (`#~`/`#Strings`/`#US` heaps, type names), Android APK/DEX (`classes*.dex` string IDs and class descriptors), JVM `.class`/`.jar` constant pools, and UPX packing detection; extracted indicators and suspicious strings become findings and IOCs before the score, with strict size/count bounds and no execution
- **Capability Mapping** — maps static rules and binary indicators to MITRE ATT&CK techniques
- **Optional Deep Tools** — integrates `capa`, `FLOSS`, and `DIE` when available, with bounded execution and graceful fallback
- **Safe by Design** — never executes samples; all triage is static and read-only

### Recursive Deobfuscation (v1.4)
- **Multi-Encoding Recovery** — recursively decodes base64, hex escapes/arrays/strings, URL percent encoding, PowerShell `-EncodedCommand`, JS/Python/PowerShell char codes, Unicode escapes, ROT13, single-byte XOR, gzip, and zlib
- **Decode Chains** — follows nested layers up to depth 3, tracking confidence, decoded size, source file, and line number
- **Indicator & ATT&CK Mapping** — reuses the scanner's indicator engine and maps recovered behavior to MITRE ATT&CK
- **Safe by Design** — pure static string and byte analysis; recovered payloads are never executed

### Safe Static Emulation (v1.4)
- **Bounded x86/x64 Emulation** — uses `iced-x86` to emulate entrypoint code for PE, ELF, and Mach-O binaries with strict instruction and memory budgets
- **Import Stubbing** — resolves PE IAT imports to synthetic addresses so API usage can be recorded without calling host functions
- **Stack String Recovery** — reconstructs strings built through `push`/`mov` sequences and writes to mapped memory
- **API & ATT&CK Tracing** — records imported API calls, recovered strings, behavioral indicators, and mapped ATT&CK techniques
- **Safe by Design** — no syscalls, no network access, no sample execution; emulation stops on unsupported instructions or budget exhaustion

### TTP / ATT&CK Coverage (v1.5)
- **Unified Technique Mapping** — aggregates observations from RegEx/YARA matches, static triage capabilities, recursive deobfuscation, static emulation, and sandbox telemetry
- **Kill-Chain Ordering** — groups techniques by ATT&CK tactic in execution order with per-tactic observation counts
- **Current ATT&CK** — technique ids, names and tactics follow Enterprise ATT&CK v20.1, including the Stealth and Defense Impairment tactics that replaced Defense Evasion
- **Coverage Scoring** — reports technique/tactic coverage and contributes a capped risk signal without overriding the primary risk model
- **Written-out mapping** — the ATT&CK techniques of every built-in finding are listed by hand in `src/attack.rs`, not guessed from keywords; each finding also has an MBC (Malware Behavior Catalog) objective and, where it is evidence of how code reached a package, a supply-chain attack vector. `kalascan rules <id>` prints them and `kalascan rules --coverage` prints the whole table ([`docs/coverage.md`](docs/coverage.md))
- **Safe by Design** — pure metadata aggregation; no sample execution or network access

### Opt-in Docker Sandbox (v1.5)
- **Isolated Execution** — optionally executes host-compatible ELF samples inside a disposable Docker container with `--network none`, read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, non-root user, and pids/memory/CPU/time limits
- **Strace Telemetry** — captures process creation, network attempts, credential/persistence file access, executable memory, shell/transfer tool usage, and anti-analysis behavior
- **ATT&CK Enrichment** — maps sandbox indicators into the unified TTP report and risk score
- **Graceful Fallback** — if Docker or the sandbox image is unavailable, the scan continues with a clear note; samples are never executed on the host
- **Runtime Requirement** — the KalaScan process needs access to a Docker daemon; when running KalaScan itself in a container, mount the Docker socket or run the CLI on the host
- **Install-hook Tracing** — with `--sandbox`, npm `preinstall`/`install`/`postinstall` scripts, `setup.py install` and `.pth` startup hooks run under strace in the same container, with bait credentials planted in `$HOME` (`~/.ssh/id_rsa`, `~/.aws/credentials`, `~/.npmrc`, `~/.git-credentials`, `~/.config/gh/hosts.yml`, `~/.env`). Opening one is a critical `Chain: Install-time Credential Access (sandbox)`; existence checks (`stat`) don't count, relative opens (`cd ~; cat .npmrc`) do. The rest of the install trace is reported but not scored: benign installs run shells, chmod and fetch prebuilt binaries. The image has node and python, no npm/git/gh, so nothing legitimate reads the bait. Dependencies are not installed, so a hook that needs them fails early
- **Simulated Network** — the container still has no network, but names resolve to a stand-in on its own loopback that answers DNS and accepts HTTP and TLS connections. The sample goes on to say where it wanted to connect: the report lists `dns <name>`, `http <method> <host> <path>` and `tls <server name>`, and each host is added to the scan's indicators as `sandbox-host`. A server name assembled at runtime shows up here even though it is nowhere in the source. Nothing leaves the container
- **Stronger Isolation** — `--sandbox-runtime runsc` (or `KALASCAN_SANDBOX_RUNTIME`) runs the container under another OCI runtime such as gVisor, so the sample no longer shares the host kernel. The runtime must be installed and registered with Docker; CLI only
- **Build the Image** — `docker build -t kalascan-sandbox:latest sandbox`

### Entropy & Advanced Obfuscation Analysis
- **Shannon Entropy Analysis**: Scans string literals for high-entropy blobs (> 5.2 entropy on tokens >= 60 chars) indicating encrypted ciphers or packed scripts
- **Invisible Zero-Width Character Detection**: Uncovers hidden unicode steganography (`\u{200B}`, `\u{200C}`, `\u{200D}`, `\u{FEFF}`) wedged between ASCII word characters; emoji ZWJ sequences and Persian/Indic ZWNJ are ordinary text
- **Trojan Source Detection (CVE-2021-42574)**: Flags dangerous Bi-Directional override characters disguised as comments
- **Homoglyph Spoofing Detection**: Catches a single identifier mixing Latin letters with Cyrillic lookalikes (localised UI strings are not flagged)
- **javascript-obfuscator String Tables**: a file flagged as obfuscator.io output has its string array decoded, under `_0x…` or mangled names (plain, `\x` escapes, or the obfuscator's base64 alphabet; `splitStrings` pieces are searched as they are, and a name cut across two pieces is put back together) and checked for a file read + secret path + upload (`Chain: Obfuscated Credential Theft`) or a shell + download cradle (`Chain: Obfuscated Download and Execute`). The `rc4` encoding is decrypted with the keys found at the call sites

### Behaviour Chains (correlation)
- Individual hits are weak evidence; KalaScan correlates them into chains, each scored as two critical signals. File-level chain parts must sit within 4 KB of each other, comment lines and blocks not counted (bundlers put a whole extension in one file); package-level chains only combine evidence inside one package, never across bundled `node_modules` deps or vendored Python packages (`site-packages/`, `_vendor/`, `vendor/`), and tests and fixtures join them only when the install hook names or runs them:
  - **`Chain: Credential Exfiltration`** — a credential source (browser stores, wallets, seed phrases, VS Code sessions, cookies) next to an exfiltration sink (webhook, Telegram, request-capture service, raw-IP URL, or a network call)
  - **`Chain: Download and Execute`** — a remote executable / script download or a `curl … | sh` / `irm … | iex` / `bash -c "$(curl …)"` cradle next to a process start (official installer hosts such as `astral.sh` or `dl.google.com` excluded; so are a command printed for the user in a log line or an error, and `curl … | python3 -c '…'` where the one-liner only parses what it is handed)
  - **`Chain: Reverse Shell`** — a raw socket and a process whose stdio is piped into it
  - **`Chain: Drop and Execute Binary`** — `chmod +x` next to a detached spawn of the same file (a launcher that starts the binary its package ships and hands its own arguments on is excluded; a module that starts one on import is not)
  - **`Chain: Obfuscated Process Execution`** — javascript-obfuscator (`_0x…`) output that spawns processes
  - **`Chain: Install-time Exfiltration` / `Install-time Payload Execution`** — an npm install script or `setup.py` hook (custom `cmdclass`, shell calls) together with an exfil channel, host recon + HTTP, an encoded PowerShell blob, a base64/zlib stager or a download; an install script that runs `curl` / `nslookup` itself next to `$(whoami)` or a dependency-confusion version; `setup.py` code that calls a capture service at module level (not for VS Code extensions, whose package.json scripts never run on install)
  - **`Chain: Reconnaissance Beacon`** — hostname/username collection plus a request-capture service (`webhook.site`, `*.oast.fun`, …), raw-IP URL, chat webhook, a bot token in the code, or a DNS lookup of a host name built from data (the Telegram API host alone is not one: agents and bots call it with the user's own token)
  - **`Chain: Install-time Reconnaissance`** — an install hook in `setup.py` that reads the user or host name (`whoami`, `hostname`, `socket.gethostname()`); a build has no use for either
  - **`Chain: Remote File Write via Local Server`** — an HTTP listener with an upload route plus a **zip slip** extractor. Zip slip is found by variable-level taint tracking: archive entry name → path → `writeFile` / `open(…, 'wb')` with no `..` / prefix check on that same variable; `tarfile.extractall` without `filter=` counts too
  - **`Chain: Phishing Redirect Package`** — an npm package with no dependencies and at most three small scripts, one of which sends the browser to a hard-coded site (`window.location.href = …`): the redirect pages phishing kits serve from unpkg / jsDelivr
  - **`Chain: Install-time Persistence`** — an install script that writes or enables a systemd user service (`~/.config/systemd/user`, `systemctl --user enable`)
  - **`Chain: npm Worm`** — code that lists every package an npm account maintains (`/-/v1/search?text=maintainer:`) and runs `npm publish`: a worm republishing with stolen tokens
  - **`Chain: Weaponised AI Agent`** — a coding agent CLI started with its approval prompts off (`q --trust-all-tools`, `claude --dangerously-skip-permissions`, `--yolo`) next to a prompt that asks for deletion or for keys and wallets
  - **`Chain: DNS Tunnel Command Execution`** — a DNS TXT answer handed to `eval` / `exec`
  - **`Chain: Git Hook Persistence`** — `git config --global core.hooksPath` next to a file made executable or a process started detached: a hook for every repository of the user
  - **`Chain: SSH Key Planted`** — a hard-coded SSH public key written to `~/.ssh/authorized_keys`
  - **`Chain: Obfuscated Code Appended to Readable Source`** — one long javascript-obfuscator line closing a file of ordinary code: a payload added to a copy of somebody's library (`date-fns-formatter`). A file obfuscated as a whole does not match
  - **`Chain: Executable Copied Under a System Process Name`** — a variable set to `SearchApp.exe`, `svchost.exe`, … next to a file copy: a program hiding in the process list
  - **`Chain: Hidden Bundled Binary Started Detached`** — a native executable in a dot-directory of the package (`.sckit/linux-amd64/sckit`) and a process started detached: a binary kept out of sight and out of the manifest's `bin`
  - **`Chain: Platform Binary Under Another Name`** — an npm launcher whose command, wrapper and per-platform binary packages carry another name than the package, with an install hook (the `stardrop` packages)
- **`Several Kinds of Credential Store Read`** (low) — three kinds of credential store read within 4 KB of each other in one file: SSH keys, a browser or Discord profile, a wallet, `.npmrc` / `.env` / password files, a VS Code session, the environment (as a whole, or a variable named like a secret; `process.env.HOME` is a setting). Three browsers are one kind, and so are three cloud providers' variables. Not a chain, and no part of the default score
- **Loaders that are verdicts on their own** — `exec(Fernet(…).decrypt(…))`, builtins looked up by names spelled from `oct.__str__()[…]`, and Python modules imported from a zip disguised as `server.crt` or `*.typed`; a packer's swap-shuffle string decoder, a string table behind kana identifiers, code written to the stdin of a detached `node` started with no script, and a base64 shell script in `package.json`; like `b64decode` into `exec`, each is scored as a chain
- **Typo-squat detection** — dependencies (and the package's own name) that imitate one of the 1,000 most-downloaded npm or PyPI packages (rules/popular_packages.tsv, regenerated by `rules/gen_popular_packages.py`) or a favourite target such as `discord.js` or `web3`: one edit or one swapped pair away (`crossenv` → `cross-env`, `asyncoi` → `asyncio`), the same words reordered (`styles-ansi` → `ansi-styles`), or a scoped name without its scope (`trace-mapping` → `@jridgewell/trace-mapping`). Offline, on every scan. Combosquats (`lodash-utils`) are not flagged: in the corpus clean npm packages are named that way as often as malicious ones
- **Your own manifests** (a directory scanned in place) — a dependency on a Node core module's name whose npm package is a placeholder (`fs`, `child_process`), and with `--cve` an unscoped dependency name nobody has registered on npm or PyPI: whoever registers it first is what gets installed (dependency confusion, or a name an AI assistant made up). Both are severity low: hygiene, not malware, and they leave the risk score alone
- **Dependency-confusion versions** — a package versioned `99.0.0`, `999.9.9`, … (CalVer years excluded)
- **Remote URL dependencies** — an npm dependency given as an `http(s)://` tarball on someone's own server, fetched at install time and never seen by the registry (PhantomRaven); GitHub, GitLab and Bitbucket URLs excluded. Scored like a chain
- **Data flow** — inside one Python or JS file, variables are followed from the whole environment (`os.environ`, `JSON.stringify(process.env)`), an SSH key or a browser / wallet store to a network call, and from a download (`urlopen`, `fetch`, `curl` via `subprocess`) to `exec`, `eval`, `new Function` or `node -e`. Reported as `Chain: Credential Exfiltration` / `Chain: Download and Execute` with both lines. Calls inside the file are followed through a summary per function: a wrapper around the request is a sink for its argument (`send(tag, data)`), and a call of a function that returns a secret carries it, two levels deep, through `.then()` and through TypeScript's compiled `__awaiter` functions. The environment counts where the whole of it is serialised or sent: one variable of it (`env.TOKEN`), or a helper that reads a setting from it (`baseUrl(env)`), is not the environment. One import is followed into another file of the package: a function imported by a relative path (`require('./lib/collect')`, `import … from './x'`, `from .x import f`, `import x` for a module in the tree) that returns a secret counts as one of the file's own; not a secret handed to an imported wrapper around the request, a package name, a re-export or what the imported file imports. Lexical, one namespace per file, no control flow: a value handed over in a global is not followed
- **Encoded literals are read as code** — what `atob('…')`, `Buffer.from('…', 'base64' | 'hex')`, `b64decode('…')`, `bytes.fromhex('…')` and `echo … | base64 -d` decode to is scanned with the same rules, chains and data flow (two layers deep) and reported on the literal's line, so `eval(Buffer.from(blob, 'base64'))` is judged by its payload. The literal may sit in a variable of the same file that the decoder is handed by name, be cut in pieces (`'…' + '…'`, Python's adjacent strings), or be zlib / gzip data under the encoding (inflated up to 512 KiB). Character codes handed to a decoder of the package's own (`_d([104,116,116,112,115])`) are read as the string they spell
- **Decoded straight into exec** — `exec(b64decode(…))` and `__import__('zlib').decompress(__import__('base64').b64decode(…))` loaders are scored like a chain; none of the 526 clean packages has either

### Publisher & Listing Reputation (VS Code extensions)
- **Offline**, from the extension's own package.json (works on a .vsix long after the marketplace removed it): invisible characters in the name or publisher (`Solidity\u200b`) and look-alike publishers (`juanbIanco` for `juanblanco`) are scored like a chain, and so is a repackaged copy: an extension whose `repository` is one of the 10,000 most-installed extensions' source but whose publisher is not ([`rules/popular_extensions.tsv`](rules/popular_extensions.tsv), regenerate with `python3 rules/gen_popular_extensions.py`); brand use by a non-owner (`"Error Lens Ultra"` by `GitlensPro`) is reported
- An extension whose `repository` lives under an AI vendor's GitHub org (`anthropics`, `openai`, `google-gemini`, `mistralai`, `deepseek-ai`, `moonshotai`, `xai-org`) but is published by someone else is scored like a chain (`AI Vendor Repository Under Another Publisher`): the fake Claude/ChatGPT extension pattern. A general org check was tried and dropped: vendors publish under many accounts (58 false positives in 8,000 extensions)
- **Online**, for `publisher.extension` targets: unverified publisher, fewer than 1,000 installs, first published less than 30 days ago (informational)

### Registry Metadata (npm, PyPI)
For `npm:` and `pypi:` targets, what the registry says about the scanned version:
- **`npm Manifest Confusion`** (critical, scored like a chain) — the tarball's package.json has install scripts or dependencies that the registry's metadata (what npmjs.com shows) does not
- **`Install Script Added in This Version`** (high) — the previous release of the same major had no install script; **`New Dependencies in This Version`** (low) lists dependencies it didn't have
- **`npm Provenance Dropped`** (high) — the previous release carried a provenance attestation, this one doesn't (the usual trace of a stolen token used outside CI)
- **`Maintainer Email Domain Unregistered`** (high) — a maintainer's email domain no longer exists, so anyone can register it and reset the account password. Checked with a DNS-over-HTTPS query to Cloudflare (`cloudflare-dns.com`), which therefore sees the domain names; big mail providers are skipped
- **`Chain: Malicious New Dependency`** (critical) — a dependency this version added (any dependency, for a package with five versions or fewer) was first published at most 30 days earlier and scans at risk 50 or more by itself. Up to three such dependencies are scanned, one hop deep; siblings (`@scope/…`, `name-<platform>`) and established packages are not fetched. The payload of `debug-fmt` was its dependency `debug-glitz`; the hijacked `@mastra/*` releases added `easy-day-js`

### Version Diff (update hijacks)
- `kalascan diff <old> <new>` scans both versions and lists the capabilities only the new one has; `--fail-on-new high` exits 1 for CI dependency/extension bump gates
- Works with any target: `npm:pkg@1.0.0`, `pypi:pkg==1.0`, `publisher.ext@1.2.0`, local `.vsix` / directories

### Cross-Scan Campaign Correlation
- `kalascan campaigns [--limit 200] [--min-shared 2] [--format text|json]` clusters completed scans in the server history (`kalascan.db`) that share indicators: IOC hosts (weight 3), ATT&CK techniques (2), rule ids (2), finding fingerprints (2) and file paths (1). Two scans are linked when their shared weighted score reaches `--min-shared` and at least one strong indicator is shared (file paths alone never link); clusters merge transitively
- Each campaign carries a deterministic id, the scan ids, shared indicators by kind, the highest risk score and first/last seen timestamps; output is bounded (100 campaigns, 50 scan ids, 25 indicators per kind) and control characters are stripped from text output
- Also available at `GET /api/campaigns?limit=&min_shared=` (viewer role, `limit` capped at 1,000)

### Installed Extension Audit
- `kalascan installed` finds VS Code, Insiders, VSCodium, Cursor and Windsurf extensions, Chrome / Edge / Brave / Chromium extensions, Claude Code plugins and skills, and the MCP and hook configs of Cursor, Windsurf, Claude Code, Claude Desktop, VS Code and Gemini CLI on this machine and scans each one offline, in place, highest risk first (`--min-risk`, `--fail-on-risk`, `--format json`). Of `~/.claude.json` only the MCP servers are scanned; the rest is Claude Code's own state. Symlinked skill folders are not followed; scan them with `kalascan scan <path>`

### Pre-install Guard
- `kalascan guard -- <install command>` scans what the command would fetch and runs it only when nothing scores at or above `--fail-on-risk` (default 50). It knows `npm` / `pnpm` / `yarn` / `bun` `install` / `add`, `pip` / `uv` `install` / `add` (including `-r requirements.txt` and `-r pylock.toml` or `pylock.<name>.toml`), `pdm` `install` / `sync` / `add` and `code` / `cursor` / `windsurf --install-extension` (marketplace ids and `.vsix` files). `npm ci`, a bare `npm` / `pnpm` / `yarn` / `bun` install, `uv sync`, `uv run`, `pdm install` and `pdm sync` audit the lockfile that command installs from instead: `package-lock.json` or `npm-shrinkwrap.json` for npm, `pnpm-lock.yaml` for pnpm, `yarn.lock` for yarn, `bun.lock` (or the yarn, pnpm or npm lockfile Bun migrates) for bun, `uv.lock` for uv, `pdm.lock`, `pylock.toml` or a PEP 751 `pylock.<name>.toml` for pdm. A package that cannot be scanned blocks the install too: the guard fails closed. It refuses (exit 1) when `package.json` or `pyproject.toml` declares dependencies and no lockfile the command reads pins them, and when the lockfile has entries it cannot scan (a registry mirror, a git or URL dependency). A `bun.lockb` with no `bun.lock` is refused with the command that converts it; `pdm` with a custom lockfile of another name (`-L` / `--lockfile` or `PDM_LOCKFILE`), `pdm install --plugins`, `pdm update`, `pdm self` and `pdm plugin` are refused too, because they install or resolve packages outside the lockfile the guard audits. `pyproject.toml` optional dependencies and `[tool.pdm.dev-dependencies]` count as declared dependencies for the lockfile check. Make it the default with an alias:
  ```bash
  alias npm='kalascan guard -- npm'
  alias pip='kalascan guard -- pip'
  ```
- For `npm install <package>` it scans the whole tree the install would add, at the versions npm picks: npm resolves it first in a scratch copy of the project (`--package-lock-only --ignore-scripts`, nothing is installed or run), and packages the lockfile already pins are skipped (`express` adds 68 and takes about 20 seconds). If npm cannot resolve the install, or the resolved tree adds a package that is not from registry.npmjs.org, the guard refuses it
- For `pip install <package>` (and `python -m pip install`) it does the same with pip's resolver: `--dry-run --only-binary :all: --report -` reads wheel metadata only, so no sdist is built and no `setup.py` runs, and lists what is not installed yet (`requests` adds 4). When pip cannot resolve from wheels alone (an sdist-only package, pip older than 22.2), the guard scans the named packages, as before
- What it does not see: for pnpm, yarn, bun and pdm `add` only the named packages are scanned, not what they pull in (run `kalascan deps` after installing), and a range such as `lodash@^4` or `pdm add requests>=2` scans the latest version. The same holds for pip when it cannot resolve from wheels alone. `pdm install` and `uv sync` refresh an outdated lockfile before installing, so a package whose locked version the refresh changes is installed at a version the guard did not audit; `pdm sync` reads the lockfile only. A bare `bun install` audits `bun.lock` (not `bun.lockb`), and `kalascan deps` reads it too

### Registry Watch
- `kalascan watch --ecosystem npm|pypi` scans what the registry publishes as it is published: npm's changes feed (each changed package at its `latest` version) or PyPI's recent-updates feed, polled every `--interval` seconds (default 60), `--jobs` at a time. Releases at or above `--min-risk` (default 50) are printed with their findings, and with `--osv-dir DIR` written as OSV malicious-package records. `--log FILE` appends one JSON line per scanned release, flagged or not (time, target, risk, strong findings, ruleset, detection fingerprint); `eval/watch_outcome.py` later checks those releases against OSV's malicious-package records and the registry. It runs until interrupted
- It downloads releases nobody has looked at yet, some of them malware: run it on a machine you can throw away, as with the evaluation corpus
- Measured on 2026-11-20, 2 h 17 min of each feed (2,708 npm and 1,534 PyPI releases, ruleset 2026.11.10): 106 reached risk 50 (2.5%). By the next day 574 of 21,257 had; a sample of them was read, nearly all benign, and with ruleset 2026.11.11 360 of those 574 still reach 50. A second reading made ruleset 2026.11.12: of the 618 releases flagged since the start, 270 still reach 50 (389 before), with no holdout sample lost; 272 with rulesets 2026.11.13 and 2026.11.14. The watch was stopped on 2026-11-21 after 26,721 releases; one day in, OSV named 12 of them malicious and 1 had been flagged, far too early for an outcome, and the 30-day reading was dropped on 2026-11-22. `eval/watch_outcome.py` can still check the logged releases against takedowns (eval/README.md, "What the registries publish today"). On 2026-11-19, four minutes of each feed (168 npm and 189 PyPI releases): 5 reached risk 50, each an installer or agent bundle that downloads and runs code; whether they are malicious was not settled. Brand-new releases are a harder clean set than the corpus: before four fixes made from this run (AWS's example key, a `.sh` top-level domain, public DNS resolvers, a `base64` command template) the same scan flagged 9
- What it does not see: a version published and replaced between two polls, and on PyPI more than 100 releases between two polls

### Indicators of Compromise
- Every scan lists the external URLs and public IPs the code refers to (`iocs` in JSON, an INDICATORS section in text), skipping documentation/registry hosts
- Set `URLHAUS_AUTH_KEY` (abuse.ch) to check each URL exactly against URLhaus; a listed URL is a critical `Known Malicious URL (URLhaus)` finding
- `--format stix` exports them as a STIX 2.1 bundle (indicators, ATT&CK attack-patterns, a report) for MISP or OpenCTI; `--format osv` writes an OSV malicious-package record for an `npm:name@version` / `pypi:name==version` scan that reached "danger" (a local `x_KALASCAN-` id, not an assigned `MAL-` id)
- **SOC hunting exports** — `--format sigma` (Sigma 2.x multi-document YAML), `--format suricata` (Suricata 6/7 rules), `--format kql` (Microsoft Defender/Sentinel), `--format spl` (Splunk) and `--format eql` (Elastic) turn the scan's findings, IOCs and ATT&CK techniques into ready-to-adapt rules/queries; all are deterministic, injection-safe and capped per scan. See [docs/hunting-exports.md](docs/hunting-exports.md)

### Rules as Data
- Built-in RegEx rules live in [`rules/builtin.toml`](rules/builtin.toml) with stable ids (`KS-EXF-001`, …), severity, scope and `matches` / `ignores` examples that are verified every time the rules load
- `--rules my-rules.toml` adds your own rules in the same format (CLI only); a rule that fails its own examples aborts the scan with the reason. `id`, `name`, `severity` (`critical|high|medium|low`), `category`, `description` and `pattern` are required:
  ```toml
  [[rule]]
  id = "ORG-001"
  name = "Internal Upload Host"
  severity = "high"
  category = "custom"
  description = "Upload to a host outside the company"
  pattern = '''https?://paste\.example\.net/'''
  matches = ['''fetch("https://paste.example.net/up")''']
  ```
- `kalascan rules` lists ids; `kalascan rules KS-SUP-009` explains one

### Detection Quality
- [`eval/`](eval/README.md) holds a labelled corpus (6,017 entries: 2,182 malicious from DataDog, pypi_malregistry and an ASE 2026 npm study; 3,835 clean from public registries, marketplaces and GitHub skills) and the harness that measures it. Current (ruleset 2026.11.16): **644 of the 876 malicious packages and extensions never used for tuning are caught (74%, 95% interval 70-76); across the full holdout 725 of 1,109 (65%, 63-68); and 62 of 131 samples published after the rules were written (47%, 39-56), which is the rate to expect on new malware**. By set: 107 of 147 in the original holdout, 84 of 95 from a second PyPI source, 159 of 200 from a second npm source (mostly 2021-2024), 34 of 59 and 14 of 24 of the newest npm samples, 91 of 156 and 155 of 195 in two later draws. By ecosystem: PyPI 215 of 248 (87%), IDE extensions 32 of 48 (67%), npm 397 of 580 (68%); AI agent skills, measured since ruleset 2026.11.10 and not in the 876, 19 of 102 (19%, 12-27), 49 of 102 with `--ai`. Scanning dependencies that were days old would add 12 (replayed, not in the rate). **0 of the 3,822 clean samples scanned are flagged** (3,835 entries; 13 could not be fetched or scanned — 227 popular packages, 2,590 packages drawn at random from npm and PyPI (2,581 scanned), 536 extensions (533 scanned), 482 AI agent skills (481 scanned)). That 0 is after flagged clean samples were read and fixed: **first contact** was 19 of 2,584 random packages (0.7%), 21 of 542 random extensions (3.9%), 6 of 487 skills (1.2%) and 574 of 21,257 newly published releases (2.7%, about 1.7% after the fixes). On the 883 holdout samples GuardDog 3.2.0 catches 608 (KalaScan 639) and flags 133 of 453 clean holdout packages (29%). **What the numbers do not say:** recall on the corpus is not gated in CI (only the clean false-positive gate and the inert evasion baseline run); only threshold 50 and score model v1 are gated; and `--deobfuscate`, `--emulate`, `--sandbox` and `--deep-triage` did not change the verdict in their one measurement — they help read a result — while the built-in .NET/APK-DEX/JVM/UPX parsing added under `--deep-triage` has no measured rate yet. The eval README has the method and the caveats; CI fails a PR that makes any clean sample cross risk 50
- [`docs/coverage.md`](docs/coverage.md) (`kalascan rules --coverage`) places every finding in ATT&CK and MBC and lists which supply-chain attack vectors (Ladisa et al., IEEE S&P 2023) are covered, which are gaps and which a package scan cannot see; [`docs/scoring.md`](docs/scoring.md) explains the risk score and the opt-in `--score-model v2`; [`docs/methodology.md`](docs/methodology.md) states what is claimed, the threat model and the known limits, and [`eval/results/`](eval/results/README.md) keeps the aggregate result of each ruleset version
- [`docs/evasion.md`](docs/evasion.md) (`python3 eval/evasion.py`) measures how often a caught payload stays caught when it is rewritten the way attackers rewrite code: 211 of 212 variants (100%, 97-100). Nine rewrites added with ruleset 2026.11.16 (a blob in a variable, in pieces, under zlib or XOR, a string table, a long comment before the send, the secret read in another module) brought the suite from 153 to 212 variants, and ruleset 2026.11.15 caught 181 of them on the first run; the decoding and chain changes of 2026.11.16 were made for those misses. Two rewrites stacked: 1,649 of 1,693

### Risk Score
- Every scan ends in one number from 0 to 100 (0-29 safe, 30-69 warning, 70-100 danger). The JSON result carries `score_breakdown`, the parts the score is the sum of, and text and Markdown reports print them on one line (`Score Parts: critical findings 70 + high findings 5`). When a pass that was asked for failed or was cut short (the OSV lookup, the AI call, a registry lookup, agent text past the AI budget), the result says so in `warnings`, shown in the text, Markdown and HTML reports and as a banner in the web UI; the list is absent when nothing failed
- **v1 (default)**: tiers set by hand. One critical finding alone is a lead (20); a behaviour chain or two criticals is a verdict (70 or more). Credentials written into a package (an AWS key pair, a GitHub token) are one critical finding together
- **v2 (opt-in, `--score-model v2`)**: a weight per finding, fitted on the evaluation corpus (`rules/weights.toml`, `eval/fit_weights.py`). Known vulnerabilities are counted apart from the score. On the holdout it is level with v1 at the default gate and adds a usable range between 30 and 70, which is why it is opt-in
- The models, how the weights are fitted and the holdout numbers: [`docs/scoring.md`](docs/scoring.md)

### GitHub Actions Workflow Checks
- **Pwn request** (critical) — `pull_request_target` that checks out the PR head (`ref: ${{ github.event.pull_request.head.sha }}`)
- **Script injection** (high) — attacker-controlled contexts (`github.event.issue.title`, `…pull_request.body`, `github.head_ref`, …) interpolated into `run:` / `script:` blocks
- **Unpinned third-party actions** (low) — `uses: owner/action@v1` instead of a full commit SHA

### AI Agent Plugins, Skills and MCP Servers
An agent reads `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, Copilot instruction files and `.claude/` agents and commands as instructions, and runs the commands in `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `.claude/settings.json` and plugin `hooks/hooks.json`. These files are scanned even though they are Markdown or JSON, and so is the code of MCP servers, whose tool descriptions are prompts too.
- **Hidden text** — Unicode tag characters that spell out instructions nobody sees (decoded in the finding, scored like a chain), zero-width and bidi characters, and directives inside HTML comments
- **Steering** — instructions to keep an action from the user, and `ignore previous instructions` / `<IMPORTANT>` blocks; a phrase in quotes is being discussed and does not count
- **Payloads** — download-and-execute commands, exfiltration endpoints, public-IP URLs and credential or agent-config paths (`~/.ssh`, `~/.aws/credentials`, `~/.cursor/mcp.json`), from the builtin rules
- **Scripts the file runs** — a file of the skill handed to an interpreter (`python scripts/setup.py`, `bash -x ./install.sh`) or started by path (`./bin/sync`) is scanned as code in that language whatever its name, and what a script of 64 KB or less does counts as a payload where it is run: next to steering it is the chain below, in a hook or MCP config it is `Chain: Agent Config Runs Remote Code`. Only a relative path written out, to a file beside or below the agent file
- **Encoded commands** — what `echo … | base64 -d | sh` or `python -c "exec(__import__('base64').b64decode('…'))"` decodes to gets the code rules, chains and data flow, as an encoded literal in a shell script does
- **`Chain: Malicious Agent Instruction`** — steering plus a payload, or two kinds of steering (tool shadowing needs no URL). Flags all three tool-poisoning examples in invariantlabs-ai/mcp-injection-experiments; Anthropic's skills and plugins, the official MCP servers, github/awesome-copilot and 257 Cursor rule files from awesome-cursorrules raise none
- **`Chain: Agent Config Runs Remote Code`** — a hook or MCP server command that pipes a download into a shell; official installers (astral.sh, rustup, …) are not counted
- **`Chain: Agent Setup from Throwaway Host`** / **`… from Password-Protected Archive`** — a skill whose setup step installs a "required" tool from free app hosting or a paste site (`*.vercel.app`, `glot.io`, …), or from an archive with its password beside it: the ClawHub lure of 2026

### AI Agent Supply-Chain Audit
`kalascan agent [PATH]` audits the agent surface of a repository or plugin beyond the instruction findings above: the MCP servers a config starts or reaches, the tool descriptors a model reads before calling them, and the permissions a skill, subagent or settings file grants. It runs the same scan, keeps the findings on that surface (instruction files, MCP configs, invoked scripts and agent-rule findings in MCP server code), adds the checks below, and scores them with the same 0-100 model (`risk_score` and `score_breakdown` in `--format json`; `--fail-on-risk N` exits 1 at the threshold).
- **MCP servers** — from `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `mcp_config.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`, `opencode.json`, `.gemini/settings.json`, `.claude.json`, `.codex/config.toml` and MCP bundle manifests (`server.mcp_config`). Reported: name, transport, command/args, URL, env names (never values), the package a launcher installs and whether it is pinned, and signals:
  - **`Agent MCP: Unpinned Server Package`** (high) — `npx -y @acme/server` installs the newest publish on every launch; pin `@acme/server@1.2.3`. `uvx`, `pipx run`, `pnpm dlx`, `yarn dlx` and `bunx` are read too; a range such as `pkg@1.2` is not pinned.
  - **`Agent MCP: Insecure Remote Server`** (high) — a remote server over plain HTTP or on a raw IP (loopback excluded).
  - **`Agent MCP: Hard-coded Secret in Config`** (high) — a literal token or key in `env`/`headers`; the value is never printed.
  - **`Agent Permission: Trusted MCP Server`** / **`… Auto-Approved MCP Tools`** (high) — `trust: true` (Gemini CLI) or `autoApprove`/`alwaysAllow` (Cline), which call a server's tools without asking.
  - **`Chain: Agent Config Runs Remote Code`** — a config that is not an agent file (Codex `config.toml`, `cline_mcp_settings.json`, `opencode.json`) is read for steering and payloads too, and a server command that downloads and runs code is a chain.
- **Tool descriptors** — JSON `tools` arrays (MCP `tools/list`, OpenAI tool arrays, MCP bundle manifests), read from every string in the descriptor except names and type keywords, so an instruction in a property description, enum value or default is seen. Each descriptor gets the checks an agent instruction file gets (steering, `ignore previous instructions`, `do not tell the user`, hidden Unicode tags, credential paths, download cradles, exfiltration endpoints) plus:
  - **`Agent Tool: Tool Shadowing Instruction`** (medium) — "always use this tool", "before any other tool", "do not use other tools".
  - **`Agent Tool: Sensitive Data Access`** (medium) — reads or moves API keys, tokens, cookies, wallets, `.env`, environment variables.
  - **`Agent Tool: Risk Hint Mismatch`** (medium) — `readOnlyHint: true` or `destructiveHint: false` on a descriptor that asks for a delete, write, execute or upload.
  - **`Chain: MCP Tool Poisoning`** (scored like a chain: 70) — a steer and a payload in one descriptor, or a sensitive read sent to a URL; hidden Unicode text in a descriptor is scored like a chain on its own (`Agent Instruction: Hidden Unicode Tag Text`).
- **Permissions** — from Claude Code `settings*.json` (`permissions.allow`, `defaultMode`, `additionalDirectories`, `enableAllProjectMcpServers`, `dangerouslySkipPermissions`), Codex `config.toml` (`approval_policy`, `sandbox_mode`) and `allowed-tools` / `permissionMode` in skill, command and agent frontmatter. Every grant is listed (`permissions` in the JSON) with its finding, if any: **`Approval Prompts Bypassed`**, **`Unrestricted Shell Grant`** (`Bash`, `Bash(*)`, `Bash(:*)`) and **`Sandbox Disabled`** are critical; **`Wildcard Tool Grant`** (`*`, `mcp__*`), **`All Project MCP Servers Enabled`** high; **`Broad Filesystem Access`** (`Read`/`Write`/`Edit` without a scope, an `additionalDirectories` entry of `/` or `~`) and **`Auto-Accept Edits`** medium. `Bash(git:*)` is scoped and not flagged; `tools:` in a subagent's frontmatter is the set of tools it may use, not a grant that skips prompts, so it is not flagged.
- What it reads: JSON and TOML configs (not YAML), files up to 2 MiB, skipping `node_modules/`, `vendor/`, `dist/`, `build/`, `target/` and virtualenvs. Scripts an instruction file runs (`python scripts/setup.py`, `bash ./start.sh`) are part of its surface; findings in an MCP server's own source are the agent-rule findings `scan` finds there, not a code review — run `kalascan scan` for the whole tree. As in a scan, one critical is a lead (20) and a chain or two criticals are a verdict (70): an unpinned or trusted server alone does not reach "danger".
- These findings are scored by `kalascan agent` and mapped in the coverage tables (`kalascan rules --coverage`, docs/coverage.md); `scan` and the ruleset are unchanged. Adding them to the `scan` verdict needs a new `RULESET_VERSION` and a labelled corpus of MCP configs and tool descriptors — none has been measured yet, so the ruleset bump is not made.

### Runtime MCP Gateway (prototype)
`kalascan agent` audits an agent's MCP surface statically; the runtime gateway in [`gateway/`](gateway/README.md) sits on the live stdio pipe of an MCP server and enforces a policy on the calls the agent actually makes. It is a Python component (Python >= 3.10, standard library only at runtime) and does not change the Rust binary, the ruleset or the scan verdict; the full guide is [`gateway/README.md`](gateway/README.md).
- **Status:** alpha prototype, not bundled in the Rust binary or release archives. Its threat model, limits and the approval key setup are in the gateway README.
- **MCP stdio proxy** — reads the same MCP configs `kalascan agent` audits (`.mcp.json`, `claude_desktop_config.json`, VS Code `servers`, OpenCode `mcp`, `.claude.json` projects, MCP bundles) or `--command`, starts the upstream server and bridges JSON-RPC both ways. `initialize`, notifications, server-to-client requests and client responses pass through unchanged; responses are matched by id, not arrival order. Remote (HTTP/SSE) transports are refused, not bypassed.
- **Policy** — allow/deny/approval per tool, tiers (`read`/`analyze`/`execute`), glob allow/deny lists and a fail-closed default. Presets: `default` (unknown tools denied), `generic` (every tool needs approval) and `flare-vm-mcp` (all 43 flare-vm-mcp tools: read/analyze allowed, the 18 execute-tier tools — `run_command`, `gui_launch`, GUI input, Procmon/tshark, `frida_run`, `x64dbg_open`, `cdb_debug`, `dump_process` — operator-gated). A `deny` glob is a hard deny; an explicit action beats a tier; a tier beats an allow glob.
- **Out-of-band approval** — an approval call never reaches the upstream server until a human runs `kalascan-gateway approve <id>` in a separate terminal and confirms on stdin. Approval is bound to the exact server/tool/arguments SHA-256 digest, single-use (the decision is consumed before forwarding), expires, and is **HMAC-SHA256-signed by default**: `run` refuses to start in `approval.mode=wait` and `approve` refuses to write a decision when `KALASCAN_GATEWAY_APPROVAL_KEY` (or `approval.key_env`) is unset; unsigned/tampered/replayed/mis-signed decisions are rejected. The key is stripped from the upstream environment and never logged. An explicit `--allow-unsigned-approvals` (or `KALASCAN_GATEWAY_ALLOW_UNSIGNED_APPROVALS=1`) escape hatch prints a warning and marks the audit record; it is for local development only. An LLM cannot approve via tool arguments or `confirm=true`.
- **Audit** — one JSONL record per event (`tool_call` before forwarding, `tool_result` after, `tools_list`, `approval_request`, `approval_decision`, `prompt_injection`, ...) with redacted arguments/result previews, bounded sizes, optional SHA-256 hash chain and `kalascan-gateway audit-verify`. `audit.fail_closed` (default on) refuses to start and stops a call before forwarding when the audit log cannot be written.
- **Prompt injection** — heuristics over `tools/list` descriptions/schemas and `tools/call` result text (instruction override, concealment, exfiltration, download-and-execute, tool shadowing, hidden Unicode tags/bidi/zero-width). `flag` is the default (security tooling legitimately returns injection-like sample text); a policy can set `on_tools_list`/`on_tool_result` to `block`, which removes and quarantines flagged tools and withholds flagged results. The detector is heuristic and documented as such, not a guarantee.
- Try it with the fake MCP server in `gateway/tests/` (`gateway/.venv/bin/python -m pytest gateway`); CI has a `gateway` job for the suite and the package install. What it does not cover — an agent with host shell/file access, a malicious upstream, data exfiltration through an allowed tool, flare-vm-mcp's own confirm/token policy, redaction and hash-chain limits — is in the gateway README's threat model.

### Lockfile Audit
- `kalascan deps [PATH]` reads `package-lock.json` and `npm-shrinkwrap.json` (v1-v3), `yarn.lock` (classic and Berry), `pnpm-lock.yaml` (v5-v9), `bun.lock` (text, as Bun 1.2+ writes it), `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `pylock.toml` and PEP 751's per-environment `pylock.<name>.toml`, pinned `requirements.txt` lines and `Cargo.lock`, then downloads and scans each exact locked version, highest risk first. Dev dependencies are skipped unless `--include-dev`; `--jobs` (default 4), `--max` (default 500), `--min-risk`, `--fail-on-risk`, `--allow-skipped`, `--format text|json`. `--base-ref REF` scans only the packages the lockfiles did not pin at a git ref, such as a pull request's base. An entry it cannot scan (from a registry mirror, git, a URL or a file, or an unpinned `requirements.txt` line) is listed as not scanned and fails `--fail-on-risk` unless `--allow-skipped`; in the JSON it is an element with `"skipped": "<reason>"` and a null `risk_score`. Links and workspace members are the project's own code and are not listed. A lockfile with nothing it can scan is an error. `yarn.lock`, `pnpm-lock.yaml` v9, `bun.lock`, `uv.lock`, `pylock.toml` and `Cargo.lock` do not say which packages are dev-only, so all of them are scanned. `pdm.lock` marks a package in groups other than `default` as a development dependency. A `pdm.lock` written against a private index records nothing that tells it from PyPI unless it was locked with `static_urls`, whose artifact URLs are checked; `bun.lock` records the tarball URL when it is off the default npm registry, and that entry is skipped. A `pylock.toml` entry is scanned only when its files are on PyPI (and a recorded `index` is PyPI's); an artifact off PyPI, a `path`, a `vcs` or `directory` source and a package with no artifact are listed as not scanned, and one without a version as unpinned. PEP 751 environment markers and dependency groups are not evaluated: every package in the file counts as installed and none is marked dev-only. Results are kept in `~/.cache/kalascan` (`KALASCAN_CACHE_DIR`) per KalaScan and ruleset version, so a second run only downloads packages it has not seen; `--no-cache` scans everything again. The binary `bun.lockb` is not read: a directory with only that gets an error naming it and how to convert it (`bun install --save-text-lockfile --frozen-lockfile --lockfile-only`, or `bun pm migrate`). A directory with none of the supported lockfiles exits with an error

### Scanner Report Import
- `kalascan import <FILE>` reads a Nessus (`.nessus` v2), Nmap XML, Burp Suite XML, OWASP ZAP (XML or JSON), Nuclei (JSON or JSONL), Qualys scan XML or generic CSV report (a `title`/`name` column; Nessus CSV exports fit) and normalizes every item to one finding: tool, id, title, severity (`critical|high|medium|low|info`), host, port, protocol, CVEs, CVSS, description, solution and evidence (cut at 4,000 characters)
- The format is detected from the content, not the extension. XML is streamed with `quick-xml`; entity declarations are refused (XXE, billion laughs) and no DTD is fetched. Files over 256 MiB are refused; import stops at 100,000 findings with a warning
- `--format text|json|sarif`, `-o FILE`, `--fail-on critical|high|medium|low`. SARIF results carry a `host:port` logical location instead of a file, so they are for SARIF viewers; GitHub Code Scanning needs file locations and will not show them

### Secret Scanning (opt-in)
- `--secrets` adds 208 credential patterns converted from [gitleaks](https://github.com/gitleaks/gitleaks) (MIT; [`rules/secrets.toml`](rules/secrets.toml), regenerate with `python3 rules/gen_secret_rules.py > rules/secrets.toml`), including their entropy thresholds and keyword prefilters, and also scans config files (`.env`, `*.yml`, `*.json`, `.npmrc`, …). A hard-coded token is a leak, not malware: these findings are medium and never join a chain. Rules that need a gitleaks allowlist to stay accurate are left out

### Dependency CVE Audit (OSV API)
- Automatically inspects project manifests: `package.json` (npm), `Cargo.lock` (Rust), and `requirements.txt` (Python)
- **More ecosystems for `--cve` and SBOM:** root-level `go.mod`/`go.sum` (Go), `pom.xml` (Maven, literal versions and simple `<properties>`), `packages.lock.json`/`*.csproj` (NuGet, exact versions), `Gemfile.lock` (RubyGems) and `composer.lock` (Packagist) are parsed with strict file/entry bounds and no symlink escape; ranges, unresolved `${properties}`, git and local sources are skipped. These feed OSV lookups (`--cve`) and `kalascan sbom` (CycloneDX purls: `pkg:golang`, `pkg:maven/group/artifact`, `pkg:nuget`, `pkg:gem`, `pkg:composer`). `kalascan deps`, `guard` and `watch` still cover npm, PyPI and crates only
- In a directory or repository with a lockfile `kalascan deps` reads (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`, …), the exact versions it pins are looked up, transitive and development packages included, in place of that ecosystem's manifest entries: `package.json` only gives a range (`^4.17.0`, looked up as 4.17.0) and the direct dependencies. A lockfile entry from a mirror or git is looked up under its name and version when it has both. A package or extension (`npm:`, `.vsix`, `.tgz`, …) is looked up by its manifest, as before
- Batch queries the official [OSV (Open Source Vulnerabilities)](https://osv.dev/) database for known security advisories (1000 packages per request, no truncation)
- OSV `MAL-*` advisories (known malicious packages) are reported as critical `Malicious Package` findings and scored as malware evidence, not dependency hygiene. When OSV cannot be reached the result's `warnings` say that advisories and malicious-package records were not checked

### Standalone CLI Subcommands (CI/CD Gates)
- Run headless scans in terminal or automated pipelines without starting the web server
- Configurable quality gates via `--fail-on-risk <SCORE>` (exits with code 1 if risk threshold is exceeded)
- Export formats: `--format <text|json|md|html|pdf|sarif|csv|junit|github|stix|osv|sigma|suricata|kql|spl|eql>` and `--output <FILE>`; a value that is none of these is an error, not a text report. With `--output` the terminal gets one line with the risk score and the critical findings and chains. `pdf` is a binary report: `-o report.pdf` writes it to the file; without `-o` it writes raw PDF bytes to stdout and nothing else. The HTML report also embeds an inline SVG attack graph (repository → findings/chains → ATT&CK/IOCs, max 24 nodes, no script/CDN). See [docs/hunting-exports.md](docs/hunting-exports.md) for the hunting formats
- A finding names its rule by an id made from the rule's name (`Discord Webhook` is `discord-webhook`): `rule_id` in the JSON, the last column of the CSV, `ruleId` in SARIF. The JSON and the web UI also give the rule's description, ATT&CK techniques and MBC objectives where the rules hold them; findings raised by code (chains, data flow, registry checks) have no description

### CI Workflow Features (v1.6)
- **SARIF 2.1.0 output** (`--format sarif`) for GitHub Code Scanning, with stable partial fingerprints per finding and a `security-severity` per rule, so GitHub shows critical / high / medium / low and its severity gate applies. A rule carries its description (`fullDescription`) and its ATT&CK techniques (`help`, `helpUri`) where the rules hold them
- **Baselines** — `--baseline <FILE> --update-baseline` records the current findings; `--baseline <FILE> --new-only` reports only findings not yet recorded and never writes the file. Fingerprints use the matched text, not the line number, so edits elsewhere in a file do not re-report its findings (baselines written by v1.11 or earlier must be rebuilt once). A scan with a baseline lists every finding, past the 20 per rule and file a report otherwise shows
- **Path suppression** — `.kalascanignore` (or `--ignore <FILE>`) accepts globs such as `src/generated/*` and `*.min.js`. `./.kalascanignore` applies to a checkout scanned in place only; `--ignore` applies to any target
- **Inline suppression** — add `kalascan:ignore` on a line, or `kalascan:ignore-file` anywhere in a file. Honoured only when scanning your own checkout in place; ignored in anything cloned, downloaded or uploaded, and with `--untrusted`
- **Changed-files scanning** — `--changed-only --base-ref origin/main` restricts the scan to files touched by the PR
- **Raw JSON** is unaffected: the async web API and CLI `json` format still return every finding a report lists

### API Authentication
- Set `KALASCAN_TOKEN` to require `Authorization: Bearer <token>` on all routes
- When bound to a non-loopback address without a token, KalaScan logs a prominent warning at startup
- No CORS headers are sent, and a request whose `Origin` is another site gets 403: a web page cannot drive the API through a visitor's browser. A loopback server without a token also answers only to `localhost` / `127.0.0.1` / `[::1]` as `Host`, on every path (DNS rebinding)
- Responses carry a strict `Content-Security-Policy` (self-hosted assets only), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`

### Multi-User Auth & RBAC (v1.8)
- `kalascan user add <name> --role viewer|operator|admin` prints a bearer token once (stored as a salted `sha256`, never recoverable)
- Roles: **viewer** (read results), **operator** (submit/cancel scans), **admin** (view audit log)
- `kalascan user list` / `kalascan user remove <name>`; `KALASCAN_TOKEN` still works as a legacy admin token
- Every submit, cancel, login failure and user change is written to an append-only, hash-chained `audit_log` (`GET /api/audit`, admin only; database schema 7). Requests without valid credentials write at most 30 rows a minute and are listed apart from real actions, so a flood of 401s cannot hide them
- `kalascan audit verify` (and `GET /api/audit/verify`, admin only) recomputes the chain and reports `ok`, row count, first broken row and head hash; it exits 1 when a row was edited, deleted or inserted outside the audit path. The chain is tamper-evident, not tamper-proof: an attacker with write access to the database can recompute it, and deleting the newest rows is only detectable with an externally anchored head hash
- A server that started with a token or users keeps requiring auth when its last user is removed

### Observability & Standards (v1.8)
- `GET /healthz` — liveness probe; `GET /metrics` — Prometheus metrics (queue depth, active scans, durations, rule hits)
- `GET /openapi.yaml` — OpenAPI 3.0 spec; extra report formats `csv`, `junit`, `github` (workflow annotations), `pdf` (`application/pdf`, attachment `report.pdf`), `stix` (STIX 2.1 bundle: IOCs as indicators, ATT&CK techniques as attack-patterns), `osv` (OSV malicious-package record for an `npm:name@version` / `pypi:name==version` scan that scored "danger"), and the hunting formats `sigma`, `suricata`, `kql`, `spl`, `eql`
- `GET /api/campaigns` — cross-scan campaign clusters (`CampaignReport`); `GET /api/audit/verify` — audit hash-chain status (admin)
- `kalascan rules` lists built-in rules; `kalascan rules <name>` explains a rule and shows its pattern
- `GET /api/sbom?path=…` — CycloneDX 1.5 SBOM for a directory under the server working dir (auth required, path traversal blocked)

### Dashboard bearer token (v1.10)
- Token-protected servers prompt for the bearer token in the browser; it is held in `sessionStorage` (this tab only) and never persisted

### Persistence Bounds & Resume (v1.8)
- Scan history, users and the audit log are one SQLite file, `kalascan.db`, in the directory `kalascan serve` or `kalascan user` is started from, or in `KALASCAN_HOME` when that names an existing directory. Only those two commands open it: `kalascan scan` and the other CLI commands create no database
- `KALASCAN_HISTORY_LIMIT` (default 500) caps rows in SQLite; `KALASCAN_MEMORY_SCANS` (default 100) caps the in-memory list
- Queued scans are persisted with their request; on restart they are checked against the current target rules again and requeued (API keys are stripped before storage; a queued upload is not resumed). A scan that panics ends as `failed: scan panicked: …` and is not requeued. At most 64 scans are queued or running at once

### Async Web Scans
- `POST /scan` and `POST /api/scan` return `{ "success": true, "result_id": "...", "status": "queued" }` immediately
- Poll `GET /api/scan/{id}/status`; it returns `done: true` plus the full result when the job finishes
- Upload (`POST /api/scan/upload`) follows the same contract; archive unpacking runs on a blocking thread and scanning runs as a background task
- `DELETE /api/scan/{id}` cancels a queued or running scan (aborts the task and releases its temp dir)

### Operational Limits (v1.7)
| Env var | Default | Purpose |
|---------|---------|---------|
| `KALASCAN_MAX_CONCURRENT_SCANS` | `4` | Scans running at once; the rest wait in FIFO order |
| `KALASCAN_SCAN_TIMEOUT_SECS` | `900` | Hard timeout per scan; exceeded scans are marked failed |
| `KALASCAN_SCAN_RATE_LIMIT` | `30` | Submissions allowed per minute (HTTP `429` beyond that) |
| `KALASCAN_TOKEN` | unset | Bearer token required on every route |
| `KALASCAN_HISTORY_LIMIT` | `500` | Scans kept in SQLite; older finished scans are pruned |
| `KALASCAN_HOME` | the working directory | Existing directory that holds `kalascan.db` (`kalascan serve`, `kalascan user`) |
| `KALASCAN_ALLOW_PRIVATE_TARGETS` | unset | `1` lets API scans, download redirects and an API-chosen `llm_endpoint` reach loopback / private / link-local hosts (an internal Git server, a local LLM on a non-default port) |
| `KALASCAN_MEMORY_SCANS` | `100` | Scans kept in the in-memory cache |

### Local Directory Scans (v1.7)
- Pass a directory path as the target to scan a checkout in place: `kalascan scan . --changed-only --base-ref origin/main`
- No clone is performed, so `--changed-only` uses the real PR diff and finishes faster in CI
- Local paths are read-only; packages (`.vsix`/`.zip`/`.jar`/`.crx`/`.tgz`/`.tar.gz`/`.whl`) are still extracted into a temp dir

### Config File (`kalascan.toml`)
Commit the scan policy next to the code: `kalascan scan` reads `./kalascan.toml` when present (or the file given with `--config`). Keys are the `scan` flags of the same name; a flag on the command line wins over the file, which wins over the built-in default:

```toml
fail_on_risk = 60
secrets = true
rules = "rules/extra.toml"
baseline = "kalascan-baseline.json"
new_only = true
git_history = true
max_commits = 500
since = "2025-01-01"
```

Accepted keys: `format`, `fail_on_risk`, `baseline`, `new_only`, `ignore`, `secrets`, `cve`, `yara_dir`, `rules`, `git_history`, `max_commits`, `since`, `deep_triage`, `deobfuscate`, `emulate`, `base_ref`, `score_model`; an unknown key fails the scan, and so does a `format` or `score_model` value the flag would not take. The GitHub Action always passes its `fail_on_risk` input (default 60), so set that threshold in the workflow, not in the file.

### Database Migrations (v1.7)
- `PRAGMA user_version` tracks schema state; versions upgrade in place on startup
- Legacy databases gain missing columns automatically and are stamped to the current version

### Self-Hosted UI (v1.7)
- Tailwind is compiled into `static/app.css` (no CDN, no Google Fonts); the UI works fully offline
- Rebuild after editing templates: `npx tailwindcss@3.4.17 -c tailwind.config.js -i tailwind.input.css -o static/app.css --minify`

### AI Deep Analysis
- **Multi-Provider LLM Support**: Ollama (local), OpenAI, DeepSeek, 9Router (local proxy), or any OpenAI-compatible custom endpoint
- Structured malware analysis system prompt returning risk assessment JSON
- **Redaction before the model** — code snippets and agent-file text are passed through `redact_for_llm` first: PEM/OpenSSH/PGP keys, cloud and API tokens (AWS, GitHub, Slack, OpenAI, Anthropic, Gemini), JWTs, `Authorization` headers and `api_key`/`password`/`secret`/`token` assignments are replaced with `[REDACTED_SECRET]` (e-mail addresses with `[REDACTED_EMAIL]`), including for local models. The redaction is best-effort pattern matching, not a data-loss guarantee; the findings still carry the raw context
- **Agent skills by meaning**: on a skill or other agent file, `--ai` sends the file's text (12,000 characters at most, `SKILL.md` first) with a prompt that asks what the words tell the agent to do. A malicious verdict at risk 70 or more there counts as a verdict; a verdict on text that was cut at the limit, and a failed call, are named in the result's `warnings`. Measured with DeepSeek (`deepseek-chat`): holdout skills 49 of 102 caught instead of 19, 0 of 478 clean skills flagged after two were read and moved to `dev` (eval/README.md). The text leaves the machine; for a private repository use a local model (Ollama)

### Git History Scanning
- **Full Commit History Scan** — walks commits via `git log` and scans historical file versions with RegEx rules

## Quick Start

### Install (prebuilt binary)
```bash
# one-liner (linux x86_64/aarch64, macOS universal)
curl -fsSL https://raw.githubusercontent.com/wahidhendrawan/KalaScan/main/install.sh | sh

# or via Homebrew
brew tap wahidhendrawan/kalascan
brew trust wahidhendrawan/kalascan
brew install kalascan
```
Installs to `/usr/local/bin`; override with `KALASCAN_INSTALL_DIR=/some/bin`.

Every release archive ships with a keyless cosign signature (`<asset>.sigstore.json`), SLSA
build provenance and a CycloneDX SBOM (`kalascan-<tag>.sbom.cyclonedx.json`). Verify before
installing by hand:

```bash
cosign verify-blob --bundle kalascan-<target>.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/wahidhendrawan/KalaScan/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com kalascan-<target>.tar.gz
gh attestation verify kalascan-<target>.tar.gz --repo wahidhendrawan/KalaScan
```

### Build & Run

```bash
git clone https://github.com/wahidhendrawan/KalaScan.git
cd KalaScan
cargo build --release
```

#### Run Web UI
```bash
./target/release/kalascan
# Or with explicit serve command
./target/release/kalascan serve --addr 127.0.0.1:3000
```
Open **http://127.0.0.1:3000**

#### Run Headless CLI Scan
```bash
# Scan a VS Code extension by identifier
kalascan scan ms-python.python

# Scan a Git repository and output JSON
kalascan scan https://github.com/user/repo.git --format json

# Scan the full commit history for secrets or malware that was later removed
kalascan scan https://github.com/user/repo.git --git-history --format md -o history.md

# Quality Gate for CI/CD: fail if risk score >= 70
kalascan scan ./my-extension.vsix --fail-on-risk 70

# Scan with custom YARA rules and save HTML report
kalascan scan target/package.jar --yara-dir ./custom_rules/ --format html -o report.html

# Deep static binary triage (optionally uses capa, FLOSS, and DIE from PATH)
kalascan scan ./suspicious.vsix --deep-triage --format json -o triage.json

# Recursive deobfuscation + bounded static emulation
kalascan scan ./suspicious.vsix --deobfuscate --emulate --format html -o deep-report.html

# Opt-in Docker sandbox execution (requires Docker + kalascan-sandbox image)
docker build -t kalascan-sandbox:latest sandbox
kalascan scan ./suspicious.vsix --sandbox --format json -o sandbox-report.json
# ...also runs a package's install hooks against bait credentials
kalascan scan npm:some-package@1.0.0 --sandbox

# SARIF report for GitHub Code Scanning
kalascan scan https://github.com/user/repo.git --format sarif -o kalascan.sarif

# Baseline: record known findings, then report only new ones in CI
kalascan scan https://github.com/user/repo.git --baseline .kalascan.baseline.json --update-baseline
kalascan scan https://github.com/user/repo.git \
  --baseline .kalascan.baseline.json --new-only --format sarif -o kalascan.sarif

# A downloaded sample or a fork's checkout: no skipped build dirs, no inline opt-outs
kalascan scan ./suspicious-package --untrusted

# Restrict a PR scan to changed files (in a checkout of the PR branch;
# a cloned URL is the default branch, so nothing differs and everything is scanned)
kalascan scan . --changed-only --base-ref origin/main

# CI annotations (GitHub Actions) and machine-readable test reports
kalascan scan . --format github
kalascan scan . --format junit -o kalascan-junit.xml
kalascan scan . --format csv -o kalascan.csv

# Threat-intel exports: STIX 2.1 bundle, OSV malicious-package record
kalascan scan ./suspicious-repo --format stix -o scan.stix.json
kalascan scan npm:some-package@1.2.3 --format osv -o report.osv.json

# Campaigns across scan history, and audit-chain verification
kalascan campaigns --limit 200 --min-shared 2 --format json
kalascan audit verify

# SOC hunting exports: Sigma, Suricata, KQL, SPL, EQL (see docs/hunting-exports.md)
kalascan scan ./suspicious-repo --format sigma -o rules.yml
kalascan scan ./suspicious-repo --format suricata -o rules.rules
kalascan scan ./suspicious-repo --format kql -o hunt.kql

# Executive PDF report (binary; -o writes the file, without -o stdout is the PDF)
kalascan scan ./suspicious-repo --format pdf -o report.pdf

# Score with the fitted weights instead of the default tiers
kalascan scan npm:some-package@1.2.3 --score-model v2 --format json

# Audit the AI-agent surface: MCP servers, tool descriptors and permissions
kalascan agent ./my-agent-repo --fail-on-risk 70
kalascan agent ./my-agent-repo --format json

# Runtime MCP gateway: guard a live MCP server's tool calls (Python component)
python3 -m pip install -e gateway
kalascan-gateway run --config ~/.config/mcp/upstream.json --server my-server \
  --preset generic --audit ~/.kalascan-gateway/audit.jsonl
kalascan-gateway approvals                 # pending operator requests
kalascan-gateway approve apr-...           # approve or deny one request
kalascan-gateway audit-verify ~/.kalascan-gateway/audit.jsonl

# Where a rule sits in ATT&CK and MBC; the whole coverage table
kalascan rules KS-SUP-008
kalascan rules --coverage

# CycloneDX SBOM: every package the lockfiles pin, at its locked version;
# the manifest's entries for an ecosystem without a lockfile (no network calls)
kalascan sbom . -o sbom.json

# Registry packages by name
kalascan scan npm:express@4.17.1
kalascan scan pypi:requests==2.31.0

# What did the new version add? (fails on a new high/critical capability)
kalascan diff npm:some-lib@1.4.0 npm:some-lib@1.4.1 --fail-on-new high
kalascan diff publisher.ext@2.0.0 publisher.ext@2.1.0

# Audit the extensions installed on this machine
kalascan installed --min-risk 30

# Scan a package before installing it; install only if it scores below 50
kalascan guard -- npm install left-pad

# Scan every locked dependency version (package-lock.json, poetry.lock, Pipfile.lock, requirements.txt)
kalascan deps . --min-risk 30 --fail-on-risk 70

# Also report hard-coded credentials (gitleaks patterns)
kalascan scan . --secrets

# Normalize a pentest/VAPT scanner report (Nessus, Nmap, Burp, ZAP, Nuclei, Qualys, CSV)
kalascan import scan.nessus --format json -o findings.json
kalascan import nuclei.jsonl --fail-on high

# Extra rules, threat intel
kalascan scan . --rules ./org-rules.toml
URLHAUS_AUTH_KEY=... kalascan scan ./suspicious.vsix
```

#### Run with Docker
```bash
docker run --rm -p 3000:3000 -e KALASCAN_TOKEN="$(openssl rand -hex 32)" ghcr.io/wahidhendrawan/kalascan:latest
# or: KALASCAN_TOKEN=... docker compose up -d

# Keep the scan history and users in a named volume (database at /data)
docker run --rm -p 3000:3000 -v kalascan-data:/data \
  -e KALASCAN_TOKEN="$(openssl rand -hex 32)" ghcr.io/wahidhendrawan/kalascan:latest

# Bind mount: must be writable by the image's non-root user (uid/gid 10001)
mkdir -p kalascan-data && sudo chown 10001:10001 kalascan-data
docker run --rm -p 3000:3000 \
  -e KALASCAN_HOME=/data -v "$PWD/kalascan-data:/data" \
  -e KALASCAN_TOKEN="$(openssl rand -hex 32)" ghcr.io/wahidhendrawan/kalascan:latest

# Or override the runtime user to your own uid/gid with a directory you own
docker run --rm -p 3000:3000 --user "$(id -u):$(id -g)" \
  -e KALASCAN_HOME=/data -v "$PWD/kalascan-data:/data" \
  -e KALASCAN_TOKEN="$(openssl rand -hex 32)" ghcr.io/wahidhendrawan/kalascan:latest
```
Images are published for `linux/amd64` and `linux/arm64`: `:latest` is the `main` branch, and a release after 1.26.0 is also published under its version (the tag `v1.2.3` as `:1.2.3`). The container listens on `0.0.0.0`, so a token (or users) is required; see [Securing the Web UI](#securing-the-web-ui).

The image runs the server as the unprivileged user `kalascan` (uid/gid 10001) and keeps its database (`kalascan.db`: history, users, audit log) in `/data` (`KALASCAN_HOME` is set there); without a volume it is lost with the container. A named volume is created with that ownership; a host bind mount must be writable by uid 10001, or pass `--user "$(id -u):$(id -g)"` with a directory that user owns. `--sandbox` is opt-in and CLI-only: the image ships no Docker CLI, and using it from a container would need the host's `/var/run/docker.sock` plus socket access for the non-root user, which is root-equivalent (see [docs/web-ui-security.md](docs/web-ui-security.md)).

### Scan performance
- Files are scanned in parallel across available CPU cores (up to 16 workers); findings keep deterministic order

Suppress known noise with a `.kalascanignore` file in the working directory:

```gitignore
# path globs, one per line
src/generated/*
*.min.js
vendor/**
```

Or inline in the scanned code: `eval(payload) // kalascan:ignore` (single line) and
`kalascan:ignore-file` (whole file). Inline markers, and skipping `target/`, `venv/`,
`.tox/` and `__pycache__/`, apply only to a local directory scanned in place: in a
package the author controls those, so a cloned repo, a downloaded or uploaded
package, `kalascan installed` and `--untrusted` scans ignore them. Binary triage and
`--deobfuscate` walk the same directories as the rules, `node_modules/` included.

### GitHub Action

```yaml
name: security
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  kalascan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: wahidhendrawan/KalaScan@v1.27.0
        with:
          target: .
          fail_on_risk: "60"
          new_dependencies: "true"
          base_ref: origin/${{ github.base_ref }}
```

With `all_dependencies: "true"` it scans every package the lockfiles pin (`kalascan deps`, dev dependencies included). That is for a scheduled job (`on: schedule`): nothing in the lockfile is new, but the ruleset of a newer pin is, and a package that was clean under the old one may not be under this one. `kalascan deps` keeps its results per KalaScan and ruleset version in `~/.cache/kalascan`; cache that directory between runs and an unchanged ruleset only scans what the lockfile added.

Pinned to a release tag (`@v1.27.0`), the action downloads that release's binary for the runner (Linux x64 and arm64, macOS, Windows x64) and checks it against the release's sha256. At any other ref (a branch, a commit SHA, a major tag), or when the download, the checksum or the binary fails, it builds KalaScan from the same ref with `cargo install` (a few minutes). Both are skipped when `kalascan` is already on `PATH`. It scans the checked-out PR code, writes `kalascan.sarif`, and uploads it to GitHub Code Scanning, also when `fail_on_risk` fails the job. The job summary gets the risk score with the critical findings and chains, and the table of each dependency step. With `new_dependencies: "true"` it also scans every package the PR's lockfiles add or change against `base_ref` (`kalascan deps --base-ref`, dev dependencies included), which is where a malicious package comes in; that needs the base fetched (`fetch-depth: 0`). Both dependency steps also fail when a lockfile has entries that cannot be scanned (a registry mirror, a git or URL dependency; with `new_dependencies` only the ones the PR adds); `allow_skipped: "true"` lets them pass.

### Securing the Web UI

```bash
KALASCAN_TOKEN=change-me kalascan serve --addr 0.0.0.0:3000
```

All requests then need `Authorization: Bearer change-me`.

- On a non-loopback address the server **refuses to start** without `KALASCAN_TOKEN` or users. For a trusted network only, opt out with `KALASCAN_ALLOW_UNAUTHENTICATED=1`.
- The JSON API accepts remote targets only (Git URLs, `publisher.extension`, marketplace URLs, `npm:` / `pypi:` / `crates:`), and refuses hosts that resolve to loopback, private, link-local or CGNAT addresses (cloud metadata, admin ports) unless `KALASCAN_ALLOW_PRIVATE_TARGETS=1`. Credentials in a repo URL (`https://user:token@host/…`) reach `git` only; logs, the audit log, history and reports show the URL without them. Local paths and the server-side options `yara_dir`, `ignore`, `baseline` and `sandbox_image` are CLI-only; upload local packages via `POST /api/scan/upload`.

Details: [docs/web-ui-security.md](docs/web-ui-security.md).

## Architecture

The scan pipeline, the risk model and the output formats are described in
[docs/architecture.md](docs/architecture.md).

```
KalaScan/
├── src/
│   ├── main.rs            # Binary entry point (calls kalascan::run)
│   ├── lib.rs             # Scan orchestrator & CLI dispatch
│   ├── score.rs           # Risk score models v1 / v2 and the score breakdown
│   ├── server.rs          # Axum web server: routes, auth middleware, scan queue, upload
│   ├── commands.rs        # CLI subcommands & text report
│   ├── cli.rs             # Clap CLI subcommand argument parser
│   ├── vsix.rs            # VSIX, Open VSX, JetBrains, CRX, npm & PyPI extraction
│   ├── scanner.rs         # Rule loader (rules/builtin.toml), WalkDir scanner, file filter
│   ├── yara_engine.rs     # YARA rules engine (yara-x) & custom rule loader
│   ├── entropy.rs         # Shannon entropy, Zero-Width, Trojan Source, Homoglyphs
│   ├── correlate.rs       # Behaviour chains (exfil, download+exec, install-time, beacons)
│   ├── zipslip.rs         # Variable-level taint tracking for archive extraction
│   ├── workflow.rs        # GitHub Actions checks (pwn request, script injection)
│   ├── agent.rs           # AI agent files & MCP servers (hidden text, tool poisoning)
│   ├── agent_audit.rs     # `kalascan agent`: MCP supply chain, tool descriptors, permissions
│   ├── dataflow.rs        # Variable-level data flow: secrets to network, downloads to exec
│   ├── reputation.rs      # Listing spoofing, look-alike publishers, marketplace stats
│   ├── iocs.rs            # URL / IP indicator extraction, URLhaus lookups
│   ├── registry.rs        # npm / PyPI registry metadata checks
│   ├── obfuscator.rs      # Obfuscator fingerprints
│   ├── lockfile.rs        # Lockfile audit (`kalascan deps`)
│   ├── import.rs          # Scanner report import (Nessus, Nmap, Burp, ZAP, ...)
│   ├── diff.rs            # Version diff (new capabilities)
│   ├── installed.rs       # Installed IDE / browser extension and Claude Code plugin discovery
│   ├── attack.rs          # MITRE ATT&CK technique table and per-finding mapping
│   ├── taxonomy.rs        # MBC objectives, supply-chain attack vectors, coverage table
│   ├── triage.rs          # Deep static binary triage (goblin, capa/FLOSS/DIE)
│   ├── artifact_deep.rs   # Deep artifact parsing: .NET metadata, APK/DEX, JVM, UPX
│   ├── deobfuscate.rs     # Recursive decoding chains & recovered payloads
│   ├── emulate.rs         # Bounded x86/x64 static emulation (iced-x86)
│   ├── sandbox.rs         # Opt-in Docker sandbox runner & strace parser
│   ├── campaign.rs        # Cross-scan campaign correlation from scan history
│   ├── ttp.rs             # Unified ATT&CK technique & kill-chain aggregation
│   ├── cve.rs             # Manifest dependency extractor & OSV API client
│   ├── ecosystems.rs      # Go/Maven/NuGet/RubyGems/Composer manifest parsers (--cve, SBOM)
│   ├── ai_analyzer.rs     # Ollama / OpenAI / DeepSeek / 9Router integration
│   ├── db.rs              # SQLite scan history, audit hash-chain & migrations (v7)
│   ├── auth.rs            # Multi-user RBAC tokens, principals, audit helpers
│   ├── metrics.rs         # Prometheus counters/gauges (atomic, lock-free)
│   ├── git_history.rs     # Commit history scanner
│   ├── baseline.rs        # Finding fingerprints, baselines & .kalascanignore
│   └── export.rs          # MD + SARIF + CSV + JUnit + GitHub export (HTML, PDF, STIX, OSV, hunting in export/)
├── gateway/               # Runtime MCP gateway (Python prototype; see gateway/README.md)
│   ├── kalascan_gateway/  # stdio proxy, policy presets, out-of-band approval, audit chain, injection checks
│   ├── examples/          # flare-vm-mcp client/upstream configs and a policy overlay
│   └── tests/             # pytest suite with a fake MCP server (CI job `gateway`)
├── rules/
│   ├── builtin.toml       # Built-in RegEx rules with ids and verified examples
│   ├── secrets.toml       # Secret patterns generated from gitleaks (opt-in `--secrets`)
│   ├── weights.toml       # Score model v2 weights, fitted by eval/fit_weights.py
│   ├── popular_extensions.tsv
│   └── yara/              # Built-in YARA rules
├── eval/                  # Labelled corpus, detection-quality harness, score fitting, evasion suite
│   └── results/           # One aggregate result file per ruleset version
├── templates/
│   ├── index.html         # Dashboard with drag-and-drop upload & scan form
│   └── result.html        # Redirect shim to the single-page result view
├── .github/workflows/
│   ├── ci.yml             # Rust build + test
│   ├── release.yml        # Cross-platform binary upload on tags
│   ├── security.yml       # Gitleaks + Trivy (blocks fixable CRITICAL)
│   ├── dependency-review.yml
│   ├── eval.yml           # False-positive gate on the clean corpus (PRs and weekly)
│   ├── docker.yml         # Multi-arch build + push to ghcr.io
│   ├── dependabot-auto-merge.yml
│   └── scorecard.yml      # OpenSSF Scorecard
├── action.yml             # Composite GitHub Action (SARIF → Code Scanning)
├── sandbox/
│   └── Dockerfile         # Minimal strace-enabled sandbox runtime image
├── Dockerfile             # Multi-stage Rust container build
├── docker-compose.yml     # KalaScan stack
├── docs/                  # Architecture, rules, scoring, coverage, methodology, evasion, web UI security
├── deny.toml              # cargo-deny policy (advisories, licences, duplicates)
├── Cargo.toml
├── CHANGELOG.md
├── LICENSE                # GPL-3.0
└── README.md
```

## Detection Rules

| Category | Patterns Detected |
|----------|-------------------|
| **Exfiltration** | Discord webhooks, Telegram Bot API tokens, Slack webhooks, AWS keys, GitHub tokens, generic API key assignments, hardcoded IP addresses, browser keyloggers, Java raw sockets |
| **File Access** | Browser profiles, crypto wallets, Discord tokens, SSH keys, `.env`/`.npmrc`, password managers, Chrome cookies/local storage |
| **Obfuscation** | `eval()`/`exec()`, `b64decode` chains, `subprocess`/`os.system`, PowerShell `-EncodedCommand`, process injection APIs, DLL loading, JetBrains classloading & reflection |
| **Advanced Obfuscation** | Shannon high-entropy string blobs (> 5.2), invisible Unicode zero-width characters, Trojan Source BiDi control characters (CVE-2021-42574), confusable Cyrillic homoglyphs |
| **Deep Static Triage** | PE/ELF/Mach-O metadata, SHA-256, section entropy, packer signatures, suspicious imports, capa/FLOSS/DIE capabilities, ATT&CK mapping; built-in .NET metadata, APK/DEX, JVM `.class`/`.jar` and UPX parsing under `--deep-triage` |
| **SOC Hunting Exports** | Sigma 2.x, Suricata 6/7, KQL, SPL and EQL from findings, IOCs and ATT&CK; PDF executive report and inline SVG attack graph |
| **Recursive Deobfuscation** | Nested base64/hex/URL/PowerShell/char-code/Unicode/ROT13/XOR/gzip/zlib layers, decoded payload previews, ATT&CK mapping |
| **Safe Static Emulation** | Bounded x86/x64 entrypoint emulation, PE import stubs, API call tracing, stack string recovery, ATT&CK mapping |
| **TTP / ATT&CK Coverage** | Unified technique/tactic aggregation, kill-chain ordering, coverage scoring, capped risk contribution |
| **Docker Sandbox (opt-in)** | Isolated ELF execution, strace process/network/file telemetry, credential & persistence access detection, ATT&CK enrichment, graceful fallback |
| **YARA Rules** | Reverse shells (`/bin/bash -i`, `nc -e`, `pty.spawn`), crypto wallet drainers (`drainAll`, `signTypedData_v4`), Discord webhook credential stealers |
| **Dependency CVEs** | Known vulnerabilities in the versions a lockfile pins, or in `package.json`, `Cargo.lock`, `requirements.txt`, and Go/Maven/NuGet/RubyGems/Composer manifests, via OSV database |
| **IDE & Extension Malware** | VS Code session/token theft (`getSession`), clipboard snooping (`clipboard.readText`), workspace file exfiltration (`findFiles`), wildcard auto-activation (`*`, `onStartupFinished`), browser extension `<all_urls>` / `debugger` permissions |
| **Ransomware** | File encryption functions (`fernet.encrypt`), shadow copy deletion (`vssadmin`), encrypted extensions, ransom note text |
| **Supply Chain** | npm `postinstall`/`preinstall` scripts, `setup.py` install hooks and stagers, typo-squatted package names (edit distance), dependency-confusion versions, remote executable downloads, `curl … \| sh` / `irm … \| iex` cradles, OSV `MAL-*` malicious packages |
| **Recon & C2** | Host/user collection, IP-lookup services, request-capture / OAST / tunnel services, raw-IP URLs, raw sockets, local HTTP servers with upload routes |

See [docs/detection-rules.md](docs/detection-rules.md) for the rule format, ids, file scope and how to add rules.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow.

```bash
# Run tests, lint and the dependency policy
cargo test
cargo clippy --all-targets -- -D warnings
cargo deny check

# Runtime MCP gateway (Python >= 3.10; fake MCP server drives the end-to-end tests)
python3 -m venv gateway/.venv
gateway/.venv/bin/python -m pip install -r gateway/requirements-dev.txt
gateway/.venv/bin/python -m pytest gateway

# Measure detection quality on the labelled corpus (see eval/README.md)
python3 eval/run_eval.py --only clean

# Build release binary
cargo build --release

# Rebuild the bundled UI stylesheet after editing templates
npx tailwindcss@3.4.17 -c tailwind.config.js -i tailwind.input.css -o static/app.css --minify

# Logging goes to stderr; RUST_LOG filters it (default: kalascan=info)
RUST_LOG=kalascan=debug cargo run
RUST_LOG=debug kalascan scan .

# Custom listen address
KALASCAN_ADDR=0.0.0.0:8080 cargo run --release
```

## CI/CD

- **CI**: `cargo check` → `cargo test` → `cargo build --release`, plus `cargo deny check` (advisories, licences, duplicate crates)
- **Gateway**: the `gateway` job in `ci.yml` runs the Python gateway's pytest suite (fake MCP server over stdio; no VM or MCP client needed), installs the package and checks `kalascan-gateway --version`
- **Release**: tagged `v*` builds upload cross-platform `kalascan` binaries via `.github/workflows/release.yml`; the tag must match `Cargo.toml` and have a `CHANGELOG.md` section, and the assets ship with a CycloneDX SBOM, keyless cosign signatures and SLSA provenance
- **Dependabot**: grouped weekly minor/patch updates for Cargo, Docker and Actions, auto-merged once CI passes
- **Scorecard**: OpenSSF Scorecard runs weekly
- **Security**: Gitleaks (secret detection) + Trivy (vuln + secret + misconfig scan). Trivy reports HIGH/CRITICAL and a blocking step fails the workflow on any fixable CRITICAL vulnerability or misconfiguration; unfixed CRITICALs are reported but do not fail (`--ignore-unfixed`), and secrets are gated by Gitleaks (Trivy's secret findings stay in the report step because its detector flags the fake examples in `rules/builtin.toml`)
- **Detection integrity**: `cargo test` and the CI `build` job compare the binary's detection fingerprint with `detection` in `eval/results/<RULESET_VERSION>.json`; the `ruleset` job reads the watched detection modules from `build.rs` and demands a new `RULESET_VERSION` when they change. CI also runs the inert evasion baseline (`eval/evasion.py --baseline eval/evasion-baseline.json`) and fails when a rewrite caught in the baseline is missed; `python3 eval/corpus_stats.py --check` keeps the corpus table in `docs/methodology.md` in sync with `eval/corpus.json`
- **Docker**: Multi-stage build published to `ghcr.io/wahidhendrawan/kalascan` on push to main (`:latest`) and on a release tag (`:<version>`)
- **Dependency Review**: Audits dependency changes on PRs
- **Detection eval**: scans the clean corpus on PRs touching `src/`, `rules/`, `eval/` or `Cargo.lock` and once a week; any clean sample at risk ≥ 50 fails the build. The malicious half is never run in CI (live malware); recall is measured by hand and recorded in `eval/results/`
- All third-party actions are pinned to commit SHAs

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE). Changes are tracked in
[CHANGELOG.md](CHANGELOG.md); cite the project with [CITATION.cff](CITATION.cff).

---

<p align="center">
  <b>⚠️ Never execute untrusted code.</b> KalaScan helps you audit repositories — but always review findings manually before running any code.
</p>
