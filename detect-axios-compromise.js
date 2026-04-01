'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execSync, execFileSync } = require('child_process');

// ── IOC Constants ──────────────────────────────────────────────

const MALICIOUS_SHASUMS = {
  '2553649f2322049666871cea80a5d0d6adc700ca': 'axios@1.14.1',
  'd6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71': 'axios@0.30.4',
  '07d889e2dadce6f3910dcbc253317d28ca61c766': 'plain-crypto-js@4.2.1',
};

const C2_IP = '142.11.206.73';
const C2_HEX_IP = '490BCE8E';
const C2_DOMAIN = 'sfrclak.com';
const CAMPAIGN_ID = '6202033';

const RAT_PATHS = {
  darwin: ['/Library/Caches/com.apple.act.mond'],
  linux: ['/tmp/ld.py'],
};

const PROCESS_PATTERNS = ['com.apple.act.mond', 'ld.py', 'sfrclak', CAMPAIGN_ID];

const PRUNE_DIRS = [
  '.git',
  '.Trash',
  'Library/Mail',
  'Library/Messages',
  'Library/Photos',
  'Library/Caches',
  'Movies',
  'Music',
  'Photos',
  '.Spotlight-V100',
  '.fseventsd',
  'node_modules/.cache',
];

// ── Output Helpers ─────────────────────────────────────────────

const findings = [];

function printBanner() {
  console.log('============================================');
  console.log(' axios supply chain attack — detection scan');
  console.log('============================================');
  console.log();
}

function printOk(msg) {
  console.log(`  OK    ${msg}`);
}

function printCritical(msg, filePath) {
  console.log(`  CRITICAL  ${msg}`);
  findings.push({ severity: 'CRITICAL', message: msg, path: filePath || null });
}

function printHigh(msg, filePath) {
  console.log(`  HIGH  ${msg}`);
  findings.push({ severity: 'HIGH', message: msg, path: filePath || null });
}

function printWarning(msg, filePath) {
  console.log(`  WARNING  ${msg}`);
  findings.push({ severity: 'WARNING', message: msg, path: filePath || null });
}

function printNotice(msg) {
  console.log(`  [NOTICE] ${msg}`);
}

function printSummary() {
  const counts = { CRITICAL: 0, HIGH: 0, WARNING: 0 };
  for (const f of findings) counts[f.severity]++;

  console.log();
  console.log('============================================');
  console.log(` RESULTS: ${counts.CRITICAL} CRITICAL | ${counts.HIGH} HIGH | ${counts.WARNING} WARNING`);
  console.log('============================================');

  if (counts.CRITICAL > 0) {
    console.log(' YOUR MACHINE IS LIKELY COMPROMISED.');
    console.log(' 1. Disconnect from the network NOW');
    console.log(' 2. Do NOT rotate credentials from this machine');
    console.log(' 3. Contact your team lead from a different device');
    console.log('============================================');
    return 1;
  }
  if (counts.HIGH > 0) {
    console.log(' HIGH severity findings detected. Assume compromise — rotate all credentials from a clean machine.');
    return 1;
  }
  if (counts.WARNING > 0) {
    console.log(' Review WARNING findings above. Clean affected lockfiles and caches.');
    return 1;
  }
  console.log(' No indicators of compromise found.');
  return 0;
}

// ── Shell / FS Helpers ─────────────────────────────────────────

function safeExec(command, options) {
  try {
    return execSync(command, { encoding: 'utf8', timeout: 30000, ...options }).trim();
  } catch {
    return null;
  }
}

function safeExecFile(file, args, options) {
  try {
    return execFileSync(file, args, { encoding: 'utf8', timeout: 30000, ...options }).trim();
  } catch {
    return null;
  }
}

function safeStat(filePath) {
  try {
    return fs.statSync(filePath);
  } catch (err) {
    if (err.code === 'EACCES') {
      printNotice(`Could not access ${filePath} — re-run with sudo for full coverage`);
    }
    return null;
  }
}

function isDirectory(filePath) {
  const stat = safeStat(filePath);
  return stat ? stat.isDirectory() : false;
}

// ── CLI Argument Parsing ───────────────────────────────────────

const USAGE = `Usage: node detect-axios-compromise.js <dir> [dir ...]

Pass your projects directories as arguments to be added as additional scan roots - and any other directories that may contain node_modules or lockfiles.

Example: node detect-axios-compromise.js ~/work ~/projects /media/hobby-projects`;

function parseArgs() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.log(USAGE);
    process.exit(2);
  }

  const validDirs = [];
  for (const arg of args) {
    const resolved = path.resolve(arg);
    if (!isDirectory(resolved)) {
      console.warn(`Warning: "${arg}" does not exist or is not a directory — skipping`);
      continue;
    }
    validDirs.push(resolved);
  }
  return validDirs;
}

// ── Scan Root Deduplication ────────────────────────────────────

function isSubdirectory(child, parent) {
  const rel = path.relative(parent, child);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function computeScanRoots(userDirs) {
  let roots = [os.homedir()];

  for (const dir of userDirs) {
    const alreadyCovered = roots.some(r => dir === r || isSubdirectory(dir, r));
    if (alreadyCovered) {
      printNotice(`${dir} is already under an existing scan root — skipping`);
      continue;
    }

    // Check if the new root is a parent of any existing root (makes them redundant)
    roots = roots.filter(r => {
      if (isSubdirectory(r, dir)) {
        printNotice(`${r} is now redundant (covered by ${dir})`);
        return false;
      }
      return true;
    });
    roots.push(dir);
  }

  console.log(`Scan roots: ${roots.join(', ')}`);
  return roots;
}

// ── Phase Stubs ────────────────────────────────────────────────

function phase1() {
  console.log('[Phase 1] Checking for RAT artifacts...');

  const plat = process.platform;

  // ── 1.1 / 1.2: RAT filesystem artifacts ──
  const ratPaths = RAT_PATHS[plat] || [];
  for (const p of ratPaths) {
    const stat = safeStat(p);
    if (stat) {
      printCritical(`RAT artifact found on disk: ${p}`, p);
    } else {
      printOk(`RAT artifact not found: ${p}`);
      if (plat === 'linux' && p === '/tmp/ld.py') {
        printNotice('/tmp may be tmpfs — absence does not rule out past compromise');
      }
    }
  }

  // ── 1.3: RAT processes ──
  const psOutput = safeExec('ps aux');
  let psLines = [];
  if (psOutput) {
    psLines = psOutput.split('\n').filter(line => !line.includes('detect-axios'));
    let processFound = false;
    for (const line of psLines) {
      for (const pattern of PROCESS_PATTERNS) {
        if (line.includes(pattern)) {
          printCritical(`RAT process detected: ${line.trim()}`);
          processFound = true;
          break;
        }
      }
    }
    if (!processFound) {
      printOk('No RAT processes found');
    }
  } else {
    printNotice('Could not run ps aux — process check skipped');
  }

  // ── 1.4a: C2 network connections (lsof → ss/netstat fallback) ──
  let c2Found = false;
  let lsofAvailable = false;
  let ssAvailable = false;

  const lsofOutput = safeExec(`lsof -i @${C2_IP} -n -P`);
  if (lsofOutput !== null) {
    lsofAvailable = true;
    if (lsofOutput.length > 0) {
      printCritical(`Active C2 connection detected via lsof: ${lsofOutput.split('\n')[0]}`);
      c2Found = true;
    }
  }

  if (!lsofAvailable) {
    let fallbackOutput = null;
    if (plat === 'linux') {
      fallbackOutput = safeExec('ss -tnp');
      if (fallbackOutput !== null) ssAvailable = true;
    } else if (plat === 'darwin') {
      fallbackOutput = safeExec('netstat -na');
    }

    if (fallbackOutput) {
      for (const line of fallbackOutput.split('\n')) {
        if (line.includes(C2_IP)) {
          printCritical(`Active C2 connection detected: ${line.trim()}`);
          c2Found = true;
          break;
        }
      }
    }
  }

  // ── 1.4b: C2 zero-dep fallback (/proc/net/tcp) + process arg re-check ──
  if (plat === 'linux' && !lsofAvailable && !ssAvailable) {
    for (const procPath of ['/proc/net/tcp', '/proc/net/tcp6']) {
      try {
        const content = fs.readFileSync(procPath, 'utf8');
        for (const line of content.split('\n')) {
          const fields = line.trim().split(/\s+/);
          if (fields.length >= 2 && fields[1].toUpperCase().includes(C2_HEX_IP)) {
            printCritical(`C2 connection found in ${procPath}: ${line.trim()}`);
            c2Found = true;
          }
        }
      } catch {
        // not readable — skip
      }
    }

    for (const line of psLines) {
      if (line.includes(C2_DOMAIN) || line.includes(CAMPAIGN_ID)) {
        printCritical(`C2-related process argument detected: ${line.trim()}`);
        c2Found = true;
        break;
      }
    }
  }

  if (!c2Found) {
    printOk('No C2 connections detected');
  }

  console.log();
}

function phase2() {
  console.log('[Phase 2] Checking known package manager locations...');
  printOk('Phase 2 not yet implemented');
  console.log();
}

function phase3(_scanRoots) {
  console.log('[Phase 3] Scanning filesystem...');
  printOk('Phase 3 not yet implemented');
  console.log();
}

// ── Main ───────────────────────────────────────────────────────

function main() {
  const userDirs = parseArgs();

  printBanner();

  const scanRoots = computeScanRoots(userDirs);
  console.log();

  phase1();
  phase2();
  phase3(scanRoots);

  const exitCode = printSummary();
  process.exit(exitCode);
}

try {
  main();
} catch (err) {
  console.error(`Fatal error: ${err.message}`);
  process.exit(2);
}
