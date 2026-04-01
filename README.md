# axios Supply Chain Attack Detection Script

Zero-dependency Node.js script that scans a developer's machine for indicators of compromise from the **axios npm supply chain attack** (March 30-31, 2026).

On March 30-31, compromised versions of axios (`1.14.1` and `0.30.4`) were published to npm via a hijacked maintainer account. The malicious versions inject `plain-crypto-js@4.2.1` as a hidden dependency, which executes a postinstall script that drops a cross-platform RAT ([WAVESHAPER.V2](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package)). The dropper self-destructs and replaces its own `package.json` with a clean stub, making post-hoc detection harder.

GTIG/Mandiant attributes this activity to **UNC1069**, a financially motivated North Korea-nexus threat actor.

## Quick Start

```
curl --remote-name https://raw.githubusercontent.com/nexusmutual/axios-compromise-detector/main/detect-axios-compromise.js
node detect-axios-compromise.js ~/projects
```

⚠️ **Replace `~/projects` with the directory (or directories) where you keep your code.** The script always scans `$HOME` in addition to any paths you provide.

## Requirements

- Node.js (any version with `crypto` module -- v10+)
- macOS or Linux
- No dependencies to install

## Usage

```
node detect-axios-compromise.js <dir> [dir ...]
```

At least one directory argument is required. Pass your projects directory and any other locations that may contain `node_modules` or lockfiles:

```
node detect-axios-compromise.js ~/work ~/projects /media/shared-projects
```

`$HOME` is always scanned automatically (covers caches, global installs, trash, temp directories). Paths that fall under `$HOME` are deduplicated automatically.

## What It Checks

### Phase 1 -- RAT Artifact Detection (instant)

- Known RAT files on disk (`/Library/Caches/com.apple.act.mond` on macOS, `/tmp/ld.py` on Linux) with SHA256 verification against known WAVESHAPER.V2 hashes
- Running processes matching known RAT patterns
- Active network connections to C2 infrastructure (`142.11.206.73`, `23.254.167.216`)

### Phase 2 -- Package Manager Location Checks (seconds)

Dynamically discovers and checks:

- All Node version managers (nvm, fnm, volta, Homebrew)
- Global `node_modules` for each discovered Node version
- npm cache index, npx cache, npm install logs
- pnpm store index
- yarn (classic and berry) caches
- bun cache
- Temp directories and trash

### Phase 3 -- System-Wide Filesystem Scan

- Searches all scan roots for `plain-crypto-js` directories (both npm-style and pnpm `name@version` naming)
- Greps all lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`) for compromised shasums, package names, and version strings with context verification

## Severity Levels

| Level | Meaning | Action |
|-------|---------|--------|
| **CRITICAL** | RAT artifacts present or active C2 connection | Disconnect from network immediately. Do NOT rotate credentials from this machine. Contact your team lead from a different device. |
| **HIGH** | `plain-crypto-js` directory found on disk | Assume compromised -- the dropper executed. Rotate all credentials from a clean machine. |
| **WARNING** | Compromised version/shasum in lockfile or cache | Investigate further. Clean affected lockfiles and caches. |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Clean -- no findings |
| 1 | Findings detected (any severity) |
| 2 | Script error or incomplete scan |

## Permissions

The script runs without `sudo`. The RAT runs as the installing user, so most checks work without elevation. If a check encounters a permission error, it logs a `[NOTICE]` and continues.

## Indicators of Compromise

### Malicious Packages

| Package | Version | npm shasum |
|---------|---------|------------|
| axios | 1.14.1 | `2553649f2322049666871cea80a5d0d6adc700ca` |
| axios | 0.30.4 | `d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71` |
| plain-crypto-js | 4.2.1 | `07d889e2dadce6f3910dcbc253317d28ca61c766` |

### Network

| Indicator | Value |
|-----------|-------|
| C2 domain | `sfrclak.com` |
| C2 IP (primary) | `142.11.206.73` |
| C2 IP (secondary) | `23.254.167.216` |

### RAT Artifacts

| OS | Path | SHA256 |
|----|------|--------|
| macOS | `/Library/Caches/com.apple.act.mond` | `92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a` |
| Linux | `/tmp/ld.py` | `fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf` |

## References

- [StepSecurity: axios Compromised on npm](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan) -- initial discovery, full technical analysis of the dropper and anti-forensics
- [Google/Mandiant: North Korea-Nexus Threat Actor Compromises axios](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package) -- GTIG attribution to UNC1069, WAVESHAPER.V2 malware analysis, YARA rules
- [axios GitHub issue #10604](https://github.com/axios/axios/issues/10604) -- community triage thread

## License

MIT
