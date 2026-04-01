# axios Supply Chain Attack — Detection Script Design Spec

**Date:** 2026-04-01

**Context:** On March 30-31, 2026, compromised axios versions (1.14.1 and 0.30.4) were published to npm via a hijacked maintainer account. The malicious versions inject `plain-crypto-js@4.2.1` as a dependency, which runs a postinstall script that drops a cross-platform RAT. The malicious versions were live for ~3 hours before npm removed them. The dropper self-destructs and replaces its own `package.json` with a clean stub, making post-hoc detection harder.

**References:**
- https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan
- https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package (GTIG/Mandiant attribution to UNC1069, North Korea-nexus)

## Goal

A detect-only script that every developer runs on their machine to determine if they were affected. Reports findings in three severity tiers. Zero dependencies — runs with just `node`.

## Team Environment

- < 10 developers, macOS and Linux
- Package managers: npm and pnpm (also check yarn and bun — devs may have personal installs)
- Node version managers: nvm confirmed in use, also check fnm/volta/homebrew
- CI: GitHub Actions with ephemeral runners (secondary concern — secrets rotation handled separately)
- No EDR, no centralized security tooling — this script is the primary detection tool

## Indicators of Compromise

### Malicious Package Shasums

| Package | Version | Shasum |
|---------|---------|--------|
| axios | 1.14.1 | `2553649f2322049666871cea80a5d0d6adc700ca` |
| axios | 0.30.4 | `d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71` |
| plain-crypto-js | 4.2.1 | `07d889e2dadce6f3910dcbc253317d28ca61c766` |

### Network Indicators

| Indicator | Value |
|-----------|-------|
| C2 domain | `sfrclak.com` |
| C2 IP (primary) | `142.11.206.73` |
| C2 IP (secondary, suspected UNC1069) | `23.254.167.216` |
| C2 port | `8000` |
| C2 URL path | `/6202033` |
| C2 campaign ID | `6202033` |

### RAT Filesystem Artifacts

| OS | Path |
|----|------|
| macOS | `/Library/Caches/com.apple.act.mond` (SHA256: `92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a`) |
| Linux | `/tmp/ld.py` (SHA256: `fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf`) |

### RAT Payload SHA256 Hashes (WAVESHAPER.V2, per GTIG/Mandiant)

| Component | SHA256 |
|-----------|--------|
| SILKBELL dropper (setup.js) | `e10b1fa84f1d6481625f741b69892780140d4e0e7769e7491e5f4d894c2e0e09` |
| macOS WAVESHAPER.V2 binary | `92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a` |
| Linux Python RAT | `fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf` |
| plain-crypto-js-4.2.1.tgz | `58401c195fe0a6204b42f5f90995ece5fab74ce7c69c67a24c61a057325af668` |

## Severity Tiers

| Tier | Label | Meaning | Action |
|------|-------|---------|--------|
| 1 | CRITICAL | RAT artifacts present or active C2 connection | Disconnect from network immediately, notify team lead from a different device |
| 2 | HIGH | `plain-crypto-js` directory found anywhere on disk | Assume compromised — dropper executed. Rotate all credentials from a clean machine |
| 3 | WARNING | Compromised version string or shasum in lockfile/cache | Investigate further, clean lockfiles and caches |

## Detection Phases

### Phase 1 — RAT Artifact Detection (instant)

Fast checks that complete in under a second. If any of these hit, the machine is compromised.

| # | Check | Method | OS |
|---|-------|--------|----|
| 1.1 | RAT binary | `stat /Library/Caches/com.apple.act.mond` | macOS |
| 1.2 | RAT script | `stat /tmp/ld.py` (caveat: `/tmp` is often tmpfs on Linux, cleared on reboot — absence does not rule out past compromise) | Linux |
| 1.3 | RAT processes | `ps aux` — search for `com.apple.act.mond`, `ld.py`, `sfrclak` | Both |
| 1.4 | C2 connections | Check for connections to IP `142.11.206.73` specifically (port 8000 alone is not an indicator — too common for dev servers). Fallback chain: `lsof -i @142.11.206.73` -> `ss -tnp` filtered for `142.11.206.73` (Linux) / `netstat -na` filtered for `142.11.206.73` (macOS) -> read `/proc/net/tcp` and match hex IP `490BCE8E` (Linux, zero-dep). Also grep process args for `sfrclak` and campaign ID `6202033`. | Both |

### Phase 2 — Targeted Known-Path Checks (seconds)

#### Step 2a: Dynamic Discovery

Enumerate all package manager roots and caches. These paths vary per machine and must be discovered at runtime.

| Location | Discovery method |
|----------|-----------------|
| nvm Node versions | List dirs in `$NVM_DIR/versions/node/` or `~/.nvm/versions/node/` |
| fnm Node versions | `~/.local/share/fnm/node-versions/` or `~/Library/Application Support/fnm/node-versions/` |
| volta Node versions | `~/.volta/tools/image/node/` |
| Homebrew node | `brew --prefix node 2>/dev/null` |
| npm global root | For each discovered node version, invoke its specific npm binary: `{nvm_dir}/versions/node/{version}/bin/npm root -g` (not the ambient `npm` in PATH) |
| pnpm global root | `pnpm root -g` |
| npm cache | `npm config get cache` (typically `~/.npm`) |
| pnpm store | `pnpm store path` (e.g. `~/Library/pnpm/store/v10` on macOS, `~/.local/share/pnpm/store/v10` on Linux) |
| npx cache | `{npm_cache}/_npx/` |
| yarn classic cache | `~/.cache/yarn/` |
| yarn berry cache | `~/.yarn/berry/cache/` |
| bun cache | `~/.bun/install/cache/` |
| Temp dirs | `/tmp/`, `$TMPDIR`, `/var/folders/` (macOS) |
| Trash | `~/.Trash/` (macOS), `~/.local/share/Trash/` (Linux) |

#### Step 2b: Check Each Location

| # | Check | What to look for |
|---|-------|-----------------|
| 2.1 | Global `node_modules` (npm, pnpm, each node version) | `plain-crypto-js` directory |
| 2.2 | npm cache index | Grep `{npm_cache}/_cacache/index-v5/` for `plain-crypto-js` and compromised shasums |
| 2.3 | npx cache | Find `plain-crypto-js` dir under `{npm_cache}/_npx/` (hash-named subdirs each contain `node_modules`) |
| 2.4 | pnpm store index | Grep *contents* of files in `{pnpm_store}/v10/index/` for `plain-crypto-js` (index files are named by content hash, not package name) |
| 2.5 | pnpm virtual store | Check for `plain-crypto-js@*` dirs (pnpm uses `name@version` naming in `.pnpm/`) |
| 2.6 | yarn classic cache | Find tarballs matching `plain-crypto-js*` |
| 2.7 | yarn berry cache | Find entries matching `plain-crypto-js*` |
| 2.8 | bun cache | `stat` for `~/.bun/install/cache/plain-crypto-js@4.2.1/` |
| 2.9 | Temp dirs | Search for `plain-crypto-js` directories |
| 2.10 | Trash | Search for `plain-crypto-js` directories |
| 2.11 | npm install logs | Grep `~/.npm/_logs/` for `plain-crypto-js` and compromised shasums (catches cases where the package was installed and later cleaned up) |

### Phase 3 — Filesystem Scan ($HOME + extra dirs)

The expensive phase. Two `find` passes over each scan root with a shared prune list.

#### Scan Roots

The script requires at least one directory path as a CLI argument. If no arguments are provided, it exits with an error and usage instructions:

```
Usage: node detect-axios-compromise.js <dir> [dir ...]

Pass your projects directories as arguments to be added as additional scan roots - and any other directories that may contain node_modules or lockfiles.

Example: node detect-axios-compromise.js ~/work ~/projects /media/hobby-projects
```

`$HOME` is always included as a scan root (covers caches, global installs, trash, temp). User-provided paths are added on top. The script resolves all paths to absolute, then deduplicates: if a user-provided path is already under `$HOME` (e.g., `~/projects` when `$HOME` is `/home/johndoe`), it is skipped with a notice. Only paths that are not a subdirectory of an already-included scan root are added. The final scan root list is logged at the start of Phase 3.

#### Prune List

Skip directories that never contain node packages:
`.git`, `.Trash` (already checked in Phase 2), `Library/Mail`, `Library/Messages`, `Library/Photos`, `Library/Caches` (application caches — no npm packages; the RAT artifact at system-level `/Library/Caches/` is a different path, checked in Phase 1), `Movies`, `Music`, `Photos`, `.Spotlight-V100`, `.fseventsd`, `node_modules/.cache`

#### Pass 1 — Find plain-crypto-js directories

```
find -P <scan_roots> [prune list] -type d \( -name "plain-crypto-js" -o -name "plain-crypto-js@*" \)
```

`-P` (never follow symlinks) prevents infinite loops through circular symlinks or traversal into network mounts / external volumes linked from `$HOME`.

- `-name "plain-crypto-js"` catches npm-style `node_modules/plain-crypto-js/`
- `-name "plain-crypto-js@*"` catches pnpm `.pnpm/plain-crypto-js@4.2.1/` and bun cache `plain-crypto-js@4.2.1/`

Any match is a **HIGH** finding. If `setup.js` still exists inside the found directory (dropper cleanup failed), elevate to **CRITICAL**.

#### Pass 2 — Find and grep lockfiles

```
find -P <scan_roots> [prune list] -type f \( -name "package-lock.json" -o -name "pnpm-lock.yaml" -o -name "yarn.lock" -o -name "bun.lock" \)
```

Note: `bun.lockb` (binary format) is not greppable and is skipped. `bun.lock` (text format, default since bun 1.2) is included.

Grep each found lockfile for (in priority order):

**Primary targets (zero false-positive risk):**
- Package name: `plain-crypto-js`
- Compromised shasums:
  - `2553649f2322049666871cea80a5d0d6adc700ca` (axios@1.14.1)
  - `d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71` (axios@0.30.4)
  - `07d889e2dadce6f3910dcbc253317d28ca61c766` (plain-crypto-js@4.2.1)

**Secondary targets (require context verification):**
- Version strings `1.14.1` and `0.30.4` — only flag as a finding if `axios` appears within 5 lines of the version match. Bare version string matches without axios context are ignored to avoid false positives from unrelated packages at the same version.

Primary target matches are **WARNING** findings. Secondary target matches are **WARNING (needs verification)** — the output should indicate these require manual confirmation.

## Permission Strategy

The script runs without sudo by default. The RAT runs as the current user (spawned by `npm install`), so most checks work without elevation.

| Check | Needs sudo? | Handling |
|-------|-------------|----------|
| C2 connection check | No (RAT runs as user) | Fallback chain: `lsof` -> `ss` (Linux) / `netstat` (macOS) -> `/proc/net/tcp` (Linux) |
| `/Library/Caches/com.apple.act.mond` | Possibly (SIP/ACL may block reads on system `/Library/`) | Attempt without sudo; if EACCES, log NOTICE |
| `/tmp/ld.py` | No | — |
| `ps aux` | No (shows all processes) | — |
| All `$HOME` scans | No (user-owned) | — |
| npm/pnpm/yarn/bun caches | No (user-owned) | — |
| Global node_modules (system-installed pnpm) | Possibly (root-owned dir) | Attempt without sudo; if EACCES, log NOTICE |

For any check that gets a permission error, log:
`[NOTICE] Could not access <path> — re-run with sudo for full coverage`

## Output Format

### During Scan

```
============================================
 axios supply chain attack — detection scan
============================================

[Phase 1] Checking for RAT artifacts...
  OK    No RAT files found
  OK    No suspicious processes
  OK    No C2 connections detected

[Phase 2] Checking known package manager locations...
  Discovered: nvm (v22.20.0), npm cache (~/.npm), pnpm store (~/Library/pnpm/store/v10)
  OK    npm global: clean
  OK    pnpm global: clean
  OK    npx cache: clean
  ...

[Phase 3] System-wide scan of /Users/johndoe...
  Scanning for plain-crypto-js directories...
  Scanning lockfiles for compromised versions...
  OK    No plain-crypto-js directories found
  WARNING  Compromised shasum in /Users/johndoe/projects/foo/package-lock.json
```

### Summary — Clean

```
============================================
 RESULTS: 0 CRITICAL | 0 HIGH | 0 WARNING
============================================
 No indicators of compromise found.
```

### Summary — Warning Only

```
============================================
 RESULTS: 0 CRITICAL | 0 HIGH | 1 WARNING
============================================
 Review WARNING findings above. Clean affected lockfiles and caches.
```

### Summary — Critical

```
============================================
 RESULTS: 1 CRITICAL | 0 HIGH | 0 WARNING
============================================
 YOUR MACHINE IS LIKELY COMPROMISED.
 1. Disconnect from the network NOW
 2. Do NOT rotate credentials from this machine
 3. Contact [team lead] from a different device
============================================
```

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean — no findings of any severity |
| 1 | Findings detected (any severity) |
| 2 | Script error or incomplete scan (e.g., critical checks could not run) |

## Error Handling

All discovery commands in Step 2a (e.g., `brew --prefix`, `pnpm store path`, `npm root -g`) must be wrapped in try/catch. If a command is not found or fails, log a `[NOTICE]` and skip that location — do not abort the scan. The script should complete as much of the scan as possible even if individual discovery commands fail.

## Performance Considerations

- Phase 1 and Phase 2 are fast (stat checks, single-directory greps) — seconds at most
- Phase 3 is the bottleneck: `find` over `$HOME` can be slow on machines with large home directories
- The prune list eliminates the heaviest non-relevant subtrees (media, mail, spotlight indexes)
- Two separate `find` passes (directories + lockfiles) rather than a single pass because they search for different things (`-type d` vs `-type f`) with different name patterns
- Lockfile grep uses fixed strings, not regex, for speed
- The script should display a progress indicator during Phase 3 (e.g., "Scanning..." with elapsed time)

## Implementation Language

Zero-dependency Node.js (plain `.js` file). Rationale:
- `node` is guaranteed to be installed on every dev machine
- No need to install any runtime or tool
- Avoids the irony of using `npx` to run a script detecting npm supply chain compromise
- Can use `child_process.execSync` / `execFileSync` for system commands and `fs` / `path` for filesystem operations
- Developers run it as: `node detect-axios-compromise.js [extra-dir ...]`

## Out of Scope

- Automated remediation (detect-only)
- CI/CD runner scanning (ephemeral GitHub-hosted runners — handle via secrets rotation separately)
- Docker container scanning
- Network-level C2 blocking (handled separately at firewall/DNS level)
