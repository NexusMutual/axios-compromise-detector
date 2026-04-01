#!/usr/bin/env bash
set -euo pipefail

TMPDIR_PREFIX="axios-ioc-test"
BASE="/tmp/${TMPDIR_PREFIX}"

# Idempotent: remove previous run
if [ -d "$BASE" ]; then
  rm -rf "$BASE"
fi

mkdir -p "$BASE"

# ── 1. plain-crypto-js WITHOUT setup.js (expect: HIGH) ──────────
mkdir -p "$BASE/project-a/node_modules/plain-crypto-js"
echo '{"name":"plain-crypto-js","version":"4.2.1"}' \
  > "$BASE/project-a/node_modules/plain-crypto-js/package.json"

# ── 2. plain-crypto-js WITH setup.js (expect: HIGH + CRITICAL) ──
mkdir -p "$BASE/project-b/node_modules/plain-crypto-js"
echo '{"name":"plain-crypto-js","version":"4.2.1"}' \
  > "$BASE/project-b/node_modules/plain-crypto-js/package.json"
echo 'console.log("payload")' \
  > "$BASE/project-b/node_modules/plain-crypto-js/setup.js"

# ── 3. pnpm virtual store dir (expect: HIGH) ────────────────────
mkdir -p "$BASE/project-c/node_modules/.pnpm/plain-crypto-js@4.2.1/node_modules/plain-crypto-js"
echo '{"name":"plain-crypto-js","version":"4.2.1"}' \
  > "$BASE/project-c/node_modules/.pnpm/plain-crypto-js@4.2.1/node_modules/plain-crypto-js/package.json"

# ── 4. package-lock.json with compromised shasum (expect: WARNING) ──
mkdir -p "$BASE/project-d"
cat > "$BASE/project-d/package-lock.json" <<'LOCKFILE'
{
  "name": "my-app",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/axios": {
      "version": "1.14.1",
      "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz",
      "integrity": "sha1-JVNknyIjBJX5XKzlQOpFnMnKAco=",
      "shasum": "2553649f2322049666871cea80a5d0d6adc700ca"
    }
  }
}
LOCKFILE

# ── 5. pnpm-lock.yaml referencing plain-crypto-js (expect: WARNING) ──
mkdir -p "$BASE/project-e"
cat > "$BASE/project-e/pnpm-lock.yaml" <<'PNPMLOCK'
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      plain-crypto-js:
        specifier: ^4.2.1
        version: 4.2.1
packages:
  plain-crypto-js@4.2.1:
    resolution: {integrity: sha512-fake}
PNPMLOCK

# ── 6. package-lock.json with version 1.14.1 near "axios" (expect: WARNING needs-verification) ──
mkdir -p "$BASE/project-f"
cat > "$BASE/project-f/package-lock.json" <<'LOCKFILE2'
{
  "name": "another-app",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/axios": {
      "version": "1.14.1",
      "resolved": "https://registry.npmjs.org/axios/-/axios-1.14.1.tgz",
      "integrity": "sha512-somethingelse"
    }
  }
}
LOCKFILE2

echo "$BASE"
