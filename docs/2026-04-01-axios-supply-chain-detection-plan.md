# axios Supply Chain Detection Script — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a zero-dependency Node.js detection script that scans a developer's machine for indicators of compromise from the axios supply chain attack (March 30-31, 2026).

**Architecture:** Single `.js` file with a sequential three-phase scan pipeline: instant RAT checks, targeted package manager path checks, then system-wide filesystem search. Uses Node.js `fs`, `path`, `os`, `child_process` built-ins only. All findings are collected into an array and summarized at exit.

**Tech Stack:** Node.js (zero dependencies — `fs`, `path`, `os`, `child_process` only)

**Spec:** `docs/2026-04-01-axios-supply-chain-detection-design.md`

---

## File Structure

```
detect-axios-compromise.js    # The single detection script — all logic lives here
```

One file. No modules, no splitting. This is a script that gets copy-pasted to every dev and run once. Simplicity and auditability are paramount.

---

### Task 1: Constants, CLI Argument Parsing, and Output Helpers

**Files:**
- Create: `detect-axios-compromise.js`

**Why:** Establish the IOC constants, argument validation, scan root deduplication, and the reporting/output infrastructure that all subsequent phases depend on.

- [ ] **Step 1:** Define all IOC constants at the top of the file: malicious shasums (axios@1.14.1, axios@0.30.4, plain-crypto-js@4.2.1), C2 IP (`142.11.206.73`), C2 hex IP for `/proc/net/tcp` (`490BCE8E`), C2 domain (`sfrclak.com`), campaign ID (`6202033`), RAT artifact paths per OS, process name patterns to search for. Also define the prune list for Phase 3 find operations.

- [ ] **Step 2:** Implement CLI argument parsing using `process.argv`. Require at least one directory argument. If none provided, print usage message (as specified in the spec) and exit with code 2. Validate that each provided path exists and is a directory — warn and skip non-existent paths.

- [ ] **Step 3:** Implement scan root deduplication. Start with `$HOME` as the base scan root. For each user-provided path, resolve to absolute (`path.resolve`), then check if it is already a subdirectory of any existing scan root. If it is, log a `[NOTICE]` and skip it. If it is not, add it. Also check the reverse: if a new root is a parent of an existing root, the existing root becomes redundant. Log the final scan root list.

- [ ] **Step 4:** Implement output helpers: functions for printing `OK`, `CRITICAL`, `HIGH`, `WARNING`, `NOTICE` lines with consistent formatting. Implement a findings collector (array) that tracks severity, message, and path for each finding. Implement the summary printer that outputs the final results block and chooses the correct exit code (0=clean, 1=findings, 2=error).

- [ ] **Step 5:** Implement a helper for safely executing shell commands (wraps `execSync` / `execFileSync` in try/catch, returns stdout or null on failure). Implement a helper for safely checking file/directory existence (wraps `fs.statSync` in try/catch, logs NOTICE on EACCES).

- [ ] **Step 6:** Wire up the main function skeleton: print the banner, parse args, compute scan roots, then call phase1(), phase2(), phase3() (stubs for now), print summary, and exit.

- [ ] **Step 7:** Test manually: run `node detect-axios-compromise.js` with no args (should print usage and exit 2), run with a valid dir (should print banner, stubs, clean summary, exit 0), run with a nonexistent dir (should warn and continue with $HOME).

- [ ] **Step 8:** Commit.

---

### Task 2: Phase 1 — RAT Artifact Detection

**Files:**
- Modify: `detect-axios-compromise.js`

**Why:** These are the highest-severity, lowest-cost checks. A CRITICAL hit here means the machine is actively compromised.

- [ ] **Step 1:** Implement check 1.1 and 1.2 — RAT filesystem artifacts. On macOS (`process.platform === 'darwin'`), stat `/Library/Caches/com.apple.act.mond`. On Linux, stat `/tmp/ld.py`. Use the safe stat helper from Task 1 — if EACCES, log NOTICE. If the file exists, add a CRITICAL finding. On Linux, if `/tmp/ld.py` does not exist, log an informational note that `/tmp` may be tmpfs and absence does not rule out past compromise.

- [ ] **Step 2:** Implement check 1.3 — RAT processes. Run `ps aux` via execSync, split output by newlines, search each line for the patterns: `com.apple.act.mond`, `ld.py`, `sfrclak`, `6202033`. If any match, add a CRITICAL finding with the matching process line.

- [ ] **Step 3:** Implement check 1.4a — C2 network connections via external tools. Implement the first two tiers of the fallback chain:
  1. Try `lsof -i @142.11.206.73 -n -P` — if it returns any output, CRITICAL.
  2. If lsof fails (command not found), try `ss -tnp` on Linux or `netstat -na` on macOS, and filter output lines for `142.11.206.73`.
  If any match, add a CRITICAL finding.

- [ ] **Step 4:** Implement check 1.4b — C2 connection zero-dep fallback and process arg check. On Linux, if both `lsof` and `ss` are unavailable, read `/proc/net/tcp` and `/proc/net/tcp6` with `fs.readFileSync`, split each line by whitespace, check the second field (remote address) for hex IP `490BCE8E`. Also re-grep the `ps aux` output (already captured in step 2) for `sfrclak` and `6202033` in process arguments — this catches the C2 domain and campaign ID even if the connection check tools are unavailable. If any match, add a CRITICAL finding.

- [ ] **Step 5:** Test manually on a clean machine — all checks should report OK. Verify that on macOS the `/Library/Caches` check either reports OK or NOTICE (permission), and on Linux the `/tmp` caveat note appears.

- [ ] **Step 6:** Commit.

---

### Task 3: Phase 2 — Dynamic Discovery (Step 2a)

**Files:**
- Modify: `detect-axios-compromise.js`

**Why:** Before checking known package manager locations, we need to discover where they actually are on this specific machine. Every discovery command can fail — the script must be resilient.

- [ ] **Step 1:** Implement Node version manager discovery. Check for nvm by reading `$NVM_DIR/versions/node/` or `~/.nvm/versions/node/` — list subdirectories, each is a node version. Check for fnm at `~/.local/share/fnm/node-versions/` (Linux) and `~/Library/Application Support/fnm/node-versions/` (macOS). Check for volta at `~/.volta/tools/image/node/`. Check for Homebrew node by trying `brew --prefix node` via the safe exec helper. Collect all discovered node installation paths into an array.

- [ ] **Step 2:** Implement package manager root discovery. For each discovered node version, construct the path to its npm binary (`{node_dir}/bin/npm`) and run `{npm_binary} root -g` to get the global node_modules path. Run `pnpm root -g` via safe exec for the ambient pnpm. Collect all global node_modules paths.

- [ ] **Step 3:** Implement package manager cache/store discovery. Run `npm config get cache` (typically `~/.npm`). Derive npx cache as `{npm_cache}/_npx/`. Run `pnpm store path` via safe exec. Check for yarn classic cache at `~/.cache/yarn/`, yarn berry cache at `~/.yarn/berry/cache/`, bun cache at `~/.bun/install/cache/`. For each, verify the directory exists before adding to the list.

- [ ] **Step 4:** Implement system location discovery. Add OS-appropriate temp dirs: `/tmp/`, `$TMPDIR` (if set and different from `/tmp/`), `/var/folders/` (macOS only). Add trash dirs: `~/.Trash/` (macOS), `~/.local/share/Trash/` (Linux). For each, verify the directory exists before adding.

- [ ] **Step 5:** Print the discovery summary — list all discovered locations grouped by type (node versions, global roots, caches, temp, trash). Log NOTICE for any discovery that failed.

- [ ] **Step 6:** Test manually — verify it correctly discovers nvm, npm cache, pnpm store on the current machine. Verify it gracefully handles missing tools (e.g., no fnm, no volta, no brew, no bun).

- [ ] **Step 7:** Commit.

---

### Task 4: Phase 2 — Targeted Path Checks (Step 2b)

**Files:**
- Modify: `detect-axios-compromise.js`

**Why:** Check each discovered location for the compromised package. These are fast, targeted checks — no broad filesystem traversal.

- [ ] **Step 1:** Implement check 2.1 — global node_modules. For each discovered global node_modules path, stat `{path}/plain-crypto-js`. If it exists, add a HIGH finding. If `setup.js` exists inside it, elevate to CRITICAL.

- [ ] **Step 2:** Implement check 2.2 — npm cache index. If npm cache was discovered, grep files under `{npm_cache}/_cacache/index-v5/` for the strings `plain-crypto-js` and the three compromised shasums. Use `find` + `grep` with fixed strings (`-F`). Any match is a WARNING finding.

- [ ] **Step 3:** Implement check 2.3 — npx cache. If `{npm_cache}/_npx/` exists, search it for directories named `plain-crypto-js` or `plain-crypto-js@*` (they will be inside hash-named subdirectories). Use `find` scoped to this directory. Any match is a HIGH finding.

- [ ] **Step 4:** Implement check 2.4 — pnpm store index. If pnpm store was discovered, grep the *contents* of files under `{pnpm_store}/v10/index/` for `plain-crypto-js`. The index files are named by content hash, not package name, so a `find -name` will not work. Any match is a WARNING finding.

- [ ] **Step 5:** Implement checks 2.5 through 2.8 — pnpm virtual store, yarn caches, bun cache. Note: spec check 2.5 (pnpm virtual store) is intentionally deferred to Phase 3 — `.pnpm/plain-crypto-js@4.2.1/` directories live inside project `node_modules/`, which Phase 3 Pass 1 scans with `-name "plain-crypto-js@*"`. Scanning them separately here would be redundant. For yarn classic cache, find tarballs matching `plain-crypto-js*`. For yarn berry cache, find entries matching `plain-crypto-js*`. For bun cache, stat `~/.bun/install/cache/plain-crypto-js@4.2.1/`. Any match is a WARNING (cache) or HIGH (installed directory).

- [ ] **Step 6:** Implement checks 2.9 and 2.10 — temp dirs and trash. For each temp/trash directory that exists, run a shallow find for directories named `plain-crypto-js` or `plain-crypto-js@*`. Any match is a HIGH finding.

- [ ] **Step 7:** Implement check 2.11 — npm install logs. If `~/.npm/_logs/` exists, grep all log files for `plain-crypto-js` and the compromised shasums. Any match is a WARNING finding.

- [ ] **Step 8:** Test manually on a clean machine — all checks should report OK. Verify that missing locations (e.g., no bun cache) are silently skipped with a NOTICE at most.

- [ ] **Step 9:** Commit.

---

### Task 5: Phase 3 — System-Wide Filesystem Scan

**Files:**
- Modify: `detect-axios-compromise.js`

**Why:** Catches anything the targeted checks missed — plain-crypto-js directories in unexpected locations and compromised versions referenced in any lockfile on disk.

- [ ] **Step 1:** Implement Pass 1 — directory search. Build the `find` command with `-P` (no symlink follow), all scan roots, the prune list (as `-path` exclusions with `-prune`), and the name patterns: `-type d \( -name "plain-crypto-js" -o -name "plain-crypto-js@*" \)`. Execute it via `execSync` with `maxBuffer` set to 50 MiB (default 1 MiB will overflow on nontrivial home directories). Parse each result line — for each found directory, add a HIGH finding. Then stat `{found_dir}/setup.js` — if it exists, elevate to CRITICAL. Print progress ("Scanning for plain-crypto-js directories...") before the command.

- [ ] **Step 2:** Implement Pass 2 — lockfile search. Build the `find` command with the same scan roots, prune list, and `maxBuffer` (50 MiB), searching for `-type f \( -name "package-lock.json" -o -name "pnpm-lock.yaml" -o -name "yarn.lock" -o -name "bun.lock" \)`. Note: `bun.lockb` (binary format) is intentionally excluded — it is not greppable. Execute and collect the list of lockfile paths. Print progress ("Scanning lockfiles for compromised versions...").

- [ ] **Step 3:** Implement lockfile grepping for primary targets. For each found lockfile, run `grep -F -l` with the primary target strings: `plain-crypto-js` and each of the three compromised shasums. Fixed-string grep (`-F`) is fastest and avoids regex escaping. Any file that matches is a WARNING finding — log the file path and which target matched.

- [ ] **Step 4:** Implement secondary target matching for lockfiles. For each found lockfile, run `grep -F -B5 -A5` for `1.14.1` and `0.30.4`. This returns the match plus 5 lines of context in a single pass. Pipe the context output through a check for the string `axios` — if present, add a WARNING (needs verification) finding. If no axios in the context window, skip silently — bare version strings without axios nearby are almost certainly unrelated packages.

- [ ] **Step 5:** Handle performance and errors. Print elapsed time after Phase 3 completes. Handle `maxBuffer` errors from `find` gracefully — catch the error, log a `[NOTICE] Phase 3 scan output exceeded buffer limit — scan may be incomplete. Consider narrowing scan roots.`, and continue with whatever partial results were obtained. Note: a live progress timer during `find` execution is not feasible with `execSync` — static "Scanning..." messages before each command and elapsed time after are sufficient.

- [ ] **Step 6:** Test manually — run on the current machine, verify Phase 3 completes without errors, verify the prune list works (no traversal into `.git`, media dirs, etc.), verify timing output.

- [ ] **Step 7:** Commit.

---

### Task 6: Summary Output, Exit Codes, and Final Polish

**Files:**
- Modify: `detect-axios-compromise.js`

**Why:** Wire everything together, ensure the output format matches the spec, handle edge cases.

- [ ] **Step 1:** Implement the final summary output. Count findings by severity. Print the appropriate summary block (clean / warning / critical) as defined in the spec. For CRITICAL findings, print the "YOUR MACHINE IS LIKELY COMPROMISED" message with the three action steps.

- [ ] **Step 2:** Implement exit codes: `process.exit(0)` if no findings, `process.exit(1)` if any findings, `process.exit(2)` if the scan could not complete (catch unhandled errors in the main function with a top-level try/catch).

- [ ] **Step 3:** Review all output for consistency — ensure every check prints either an OK, a finding, or a NOTICE. Ensure no check is silently skipped without explanation. Ensure the banner and summary delimiters are visually aligned.

- [ ] **Step 4:** Test the full script end-to-end on a clean machine. Verify: exit code 0, all phases run, output matches the spec format. Test with no args (exit 2), with a nonexistent extra dir (warn + continue), with a redundant extra dir under $HOME (NOTICE + skip).

- [ ] **Step 5:** Final commit.

---

### Task 7: Create a Synthetic Test Environment and Validate Detection

**Files:**
- Create: `test/setup-fake-compromise.sh`

**Why:** We need to validate the script actually detects findings. Create a temporary directory tree that mimics the artifacts of a compromised machine, run the script against it, and verify output.

- [ ] **Step 1:** Write `test/setup-fake-compromise.sh` — a bash script that creates a temp directory and populates it with synthetic IOCs: a `node_modules/plain-crypto-js/` directory (with and without `setup.js`), a `node_modules/.pnpm/plain-crypto-js@4.2.1/` directory, a fake `package-lock.json` containing the compromised shasum for axios@1.14.1, a fake `pnpm-lock.yaml` referencing `plain-crypto-js`, and a fake lockfile with `1.14.1` near an `axios` string (secondary target). Print the temp dir path.

- [ ] **Step 2:** Run the detection script against the synthetic environment as an extra scan root: `node detect-axios-compromise.js /tmp/fake-compromise-test`. Verify that all synthetic IOCs are detected at the correct severity levels: CRITICAL for `plain-crypto-js/` with `setup.js`, HIGH for `plain-crypto-js/` without `setup.js`, HIGH for `plain-crypto-js@4.2.1/`, WARNING for shasum in lockfile, WARNING (needs verification) for version string.

- [ ] **Step 3:** Verify exit code is 1 (findings detected).

- [ ] **Step 4:** Clean up the temp directory. Commit.
