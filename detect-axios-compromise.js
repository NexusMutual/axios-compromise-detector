'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');
const { execSync, execFileSync } = require('child_process');

// ── IOC Constants ──────────────────────────────────────────────

const MALICIOUS_SHASUMS = {
  '2553649f2322049666871cea80a5d0d6adc700ca': 'axios@1.14.1',
  'd6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71': 'axios@0.30.4',
  '07d889e2dadce6f3910dcbc253317d28ca61c766': 'plain-crypto-js@4.2.1',
};

const C2_IPS = ['142.11.206.73', '23.254.167.216'];
const C2_HEX_IPS = ['490BCE8E', 'D8A7FE17'];
const C2_DOMAIN = 'sfrclak.com';
const CAMPAIGN_ID = '6202033';

const RAT_FILE_SHA256 = {
  '/Library/Caches/com.apple.act.mond': '92ff08773995ebc8d55ec4b8e1a225d0d1e51efa4ef88b8849d0071230c9645a',
  '/tmp/ld.py': 'fcb81618bb15edfdedfb638b4c08a2af9cac9ecfa551af135a8402bf980375cf',
};
const SILKBELL_SHA256 = 'e10b1fa84f1d6481625f741b69892780140d4e0e7769e7491e5f4d894c2e0e09';
const TARBALL_SHA256 = '58401c195fe0a6204b42f5f90995ece5fab74ce7c69c67a24c61a057325af668';

const RAT_PATHS = {
  darwin: ['/Library/Caches/com.apple.act.mond'],
  linux: ['/tmp/ld.py'],
};

const PROCESS_PATTERNS = ['com.apple.act.mond', 'ld.py', 'sfrclak', CAMPAIGN_ID, 'WAVESHAPER'];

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

function fileSha256(filePath) {
  try {
    const data = fs.readFileSync(filePath);
    return crypto.createHash('sha256').update(data).digest('hex');
  } catch {
    return null;
  }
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
      const hash = fileSha256(p);
      const knownHash = RAT_FILE_SHA256[p];
      if (hash && knownHash && hash === knownHash) {
        printCritical(`RAT artifact found (SHA256 confirmed WAVESHAPER.V2): ${p}`, p);
      } else {
        printCritical(`RAT artifact found on disk: ${p} (SHA256: ${hash || 'unreadable'})`, p);
      }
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

  for (const ip of C2_IPS) {
    const lsofOutput = safeExec(`lsof -i @${ip} -n -P`);
    if (lsofOutput !== null) {
      lsofAvailable = true;
      if (lsofOutput.length > 0) {
        printCritical(`Active C2 connection detected via lsof to ${ip}: ${lsofOutput.split('\n')[0]}`);
        c2Found = true;
      }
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
        const matchedIp = C2_IPS.find(ip => line.includes(ip));
        if (matchedIp) {
          printCritical(`Active C2 connection detected to ${matchedIp}: ${line.trim()}`);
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
          if (fields.length >= 2) {
            const remoteAddr = fields[1].toUpperCase();
            const matchedHex = C2_HEX_IPS.find(h => remoteAddr.includes(h));
            if (matchedHex) {
              printCritical(`C2 connection found in ${procPath}: ${line.trim()}`);
              c2Found = true;
            }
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
  console.log('[Phase 2] Discovering package manager locations...');

  const home = os.homedir();
  const plat = process.platform;

  // ── 2.1: Node version manager discovery ──
  const nodeVersionDirs = [];

  // nvm
  const nvmDir = process.env.NVM_DIR || path.join(home, '.nvm');
  const nvmVersionsDir = path.join(nvmDir, 'versions', 'node');
  try {
    if (isDirectory(nvmVersionsDir)) {
      for (const entry of fs.readdirSync(nvmVersionsDir)) {
        const full = path.join(nvmVersionsDir, entry);
        if (isDirectory(full)) nodeVersionDirs.push(full);
      }
    }
  } catch {
    printNotice('nvm discovery failed');
  }

  // fnm
  const fnmDirs = plat === 'darwin'
    ? [path.join(home, 'Library', 'Application Support', 'fnm', 'node-versions')]
    : [path.join(home, '.local', 'share', 'fnm', 'node-versions')];
  for (const fnmDir of fnmDirs) {
    try {
      if (isDirectory(fnmDir)) {
        for (const entry of fs.readdirSync(fnmDir)) {
          const full = path.join(fnmDir, entry);
          if (isDirectory(full)) nodeVersionDirs.push(full);
        }
      }
    } catch {
      printNotice('fnm discovery failed');
    }
  }

  // volta
  const voltaNodeDir = path.join(home, '.volta', 'tools', 'image', 'node');
  try {
    if (isDirectory(voltaNodeDir)) {
      for (const entry of fs.readdirSync(voltaNodeDir)) {
        const full = path.join(voltaNodeDir, entry);
        if (isDirectory(full)) nodeVersionDirs.push(full);
      }
    }
  } catch {
    printNotice('volta discovery failed');
  }

  // Homebrew node
  const brewPrefix = safeExec('brew --prefix node 2>/dev/null');
  if (brewPrefix && isDirectory(brewPrefix)) {
    nodeVersionDirs.push(brewPrefix);
  }

  // ── 2.2: Package manager root discovery (global node_modules) ──
  const globalNodeModules = [];

  for (const nodeDir of nodeVersionDirs) {
    const npmBin = path.join(nodeDir, 'bin', 'npm');
    try {
      if (fs.existsSync(npmBin)) {
        const root = safeExecFile(npmBin, ['root', '-g']);
        if (root && isDirectory(root)) globalNodeModules.push(root);
      }
    } catch {
      // skip this node version
    }
  }

  const ambientNpmRoot = safeExec('npm root -g');
  if (ambientNpmRoot && isDirectory(ambientNpmRoot)) {
    if (!globalNodeModules.includes(ambientNpmRoot)) globalNodeModules.push(ambientNpmRoot);
  }

  const pnpmRoot = safeExec('pnpm root -g');
  if (pnpmRoot && isDirectory(pnpmRoot)) {
    if (!globalNodeModules.includes(pnpmRoot)) globalNodeModules.push(pnpmRoot);
  }

  // ── 2.3: Package manager cache/store discovery ──
  let npmCache = null;
  let npxCache = null;
  let npmLogs = null;
  let pnpmStore = null;
  let yarnClassicCache = null;
  let yarnBerryCache = null;
  let bunCache = null;

  const npmCacheRaw = safeExec('npm config get cache');
  if (npmCacheRaw && isDirectory(npmCacheRaw)) {
    npmCache = npmCacheRaw;
    const npxDir = path.join(npmCacheRaw, '_npx');
    if (isDirectory(npxDir)) npxCache = npxDir;
    const logsDir = path.join(npmCacheRaw, '_logs');
    if (isDirectory(logsDir)) npmLogs = logsDir;
  }

  const pnpmStoreRaw = safeExec('pnpm store path');
  if (pnpmStoreRaw && isDirectory(pnpmStoreRaw)) pnpmStore = pnpmStoreRaw;

  const yarnClassicDir = path.join(home, '.cache', 'yarn');
  if (isDirectory(yarnClassicDir)) yarnClassicCache = yarnClassicDir;

  const yarnBerryDir = path.join(home, '.yarn', 'berry', 'cache');
  if (isDirectory(yarnBerryDir)) yarnBerryCache = yarnBerryDir;

  const bunDir = path.join(home, '.bun', 'install', 'cache');
  if (isDirectory(bunDir)) bunCache = bunDir;

  // ── 2.4: System location discovery (temp + trash) ──
  const tempDirs = [];
  const trashDirs = [];

  if (isDirectory('/tmp')) tempDirs.push('/tmp');
  const tmpdir = process.env.TMPDIR;
  if (tmpdir && tmpdir !== '/tmp' && tmpdir !== '/tmp/') {
    const resolved = tmpdir.replace(/\/+$/, '');
    if (isDirectory(resolved) && !tempDirs.includes(resolved)) tempDirs.push(resolved);
  }
  if (plat === 'darwin' && isDirectory('/var/folders')) tempDirs.push('/var/folders');

  if (plat === 'darwin') {
    const macTrash = path.join(home, '.Trash');
    if (isDirectory(macTrash)) trashDirs.push(macTrash);
  } else {
    const linuxTrash = path.join(home, '.local', 'share', 'Trash');
    if (isDirectory(linuxTrash)) trashDirs.push(linuxTrash);
  }

  // ── 2.5: Discovery summary ──
  console.log();
  console.log('  Discovery results:');

  if (nodeVersionDirs.length > 0) {
    printOk(`Node versions: ${nodeVersionDirs.length} found`);
    for (const d of nodeVersionDirs) console.log(`         ${d}`);
  } else {
    printNotice('No node version directories discovered');
  }

  if (globalNodeModules.length > 0) {
    printOk(`Global node_modules: ${globalNodeModules.length} found`);
    for (const d of globalNodeModules) console.log(`         ${d}`);
  } else {
    printNotice('No global node_modules discovered');
  }

  const caches = [
    ['npm cache', npmCache],
    ['npx cache', npxCache],
    ['npm logs', npmLogs],
    ['pnpm store', pnpmStore],
    ['yarn classic cache', yarnClassicCache],
    ['yarn berry cache', yarnBerryCache],
    ['bun cache', bunCache],
  ];
  for (const [label, val] of caches) {
    if (val) printOk(`${label}: ${val}`);
    else printNotice(`${label}: not found`);
  }

  if (tempDirs.length > 0) {
    printOk(`Temp dirs: ${tempDirs.join(', ')}`);
  }
  if (trashDirs.length > 0) {
    printOk(`Trash dirs: ${trashDirs.join(', ')}`);
  }

  console.log();

  // ── Targeted path checks ──

  const shasums = Object.keys(MALICIOUS_SHASUMS);

  // 2.1: Global node_modules
  console.log('  Checking global node_modules...');
  if (globalNodeModules.length === 0) {
    printOk('No global node_modules to check');
  } else {
    let gnmFound = false;
    for (const gnm of globalNodeModules) {
      const pkgDir = path.join(gnm, 'plain-crypto-js');
      const stat = safeStat(pkgDir);
      if (stat) {
        const setupJs = path.join(pkgDir, 'setup.js');
        const setupStat = safeStat(setupJs);
        if (setupStat) {
          const hash = fileSha256(setupJs);
          const confirmed = hash === SILKBELL_SHA256 ? ' (SHA256 confirmed SILKBELL)' : '';
          printCritical(`plain-crypto-js with setup.js found in global node_modules${confirmed}: ${pkgDir}`, pkgDir);
        } else {
          printHigh(`plain-crypto-js found in global node_modules: ${pkgDir}`, pkgDir);
        }
        gnmFound = true;
      }
    }
    if (!gnmFound) printOk('plain-crypto-js not found in global node_modules');
  }

  // 2.2: npm cache index
  console.log('  Checking npm cache...');
  if (!npmCache) {
    printOk('npm cache not found — skipping');
  } else {
    const indexDir = path.join(npmCache, '_cacache', 'index-v5');
    if (!isDirectory(indexDir)) {
      printOk('npm cache index dir not present — skipping');
    } else {
      const patterns = ['plain-crypto-js', ...shasums, TARBALL_SHA256];
      let cacheHit = false;
      for (const pat of patterns) {
        const result = safeExec(`grep -r -F -l ${JSON.stringify(pat)} ${JSON.stringify(indexDir)}`);
        if (result) {
          for (const f of result.split('\n').filter(Boolean)) {
            printWarning(`npm cache index references ${pat}: ${f}`, f);
          }
          cacheHit = true;
        }
      }
      if (!cacheHit) printOk('npm cache index clean');
    }
  }

  // 2.3: npx cache
  console.log('  Checking npx cache...');
  if (!npxCache) {
    printOk('npx cache not found — skipping');
  } else {
    const result = safeExec(`find ${JSON.stringify(npxCache)} -type d \\( -name "plain-crypto-js" -o -name "plain-crypto-js@*" \\)`);
    if (result) {
      for (const f of result.split('\n').filter(Boolean)) {
        printHigh(`plain-crypto-js found in npx cache: ${f}`, f);
      }
    } else {
      printOk('npx cache clean');
    }
  }

  // 2.4: pnpm store index
  console.log('  Checking pnpm store...');
  if (!pnpmStore) {
    printOk('pnpm store not found — skipping');
  } else {
    const pnpmIndexDir = path.join(pnpmStore, 'v10', 'index');
    if (!isDirectory(pnpmIndexDir)) {
      printOk('pnpm store index dir not present — skipping');
    } else {
      const result = safeExec(`grep -r -F -l "plain-crypto-js" ${JSON.stringify(pnpmIndexDir)}`);
      if (result) {
        for (const f of result.split('\n').filter(Boolean)) {
          printWarning(`pnpm store index references plain-crypto-js: ${f}`, f);
        }
      } else {
        printOk('pnpm store index clean');
      }
    }
  }

  // 2.6: yarn classic cache
  console.log('  Checking yarn caches...');
  if (yarnClassicCache) {
    const result = safeExec(`find ${JSON.stringify(yarnClassicCache)} -name "plain-crypto-js*"`);
    if (result) {
      for (const f of result.split('\n').filter(Boolean)) {
        printWarning(`plain-crypto-js found in yarn classic cache: ${f}`, f);
      }
    } else {
      printOk('yarn classic cache clean');
    }
  } else {
    printOk('yarn classic cache not found — skipping');
  }

  // 2.7: yarn berry cache
  if (yarnBerryCache) {
    const result = safeExec(`find ${JSON.stringify(yarnBerryCache)} -name "plain-crypto-js*"`);
    if (result) {
      for (const f of result.split('\n').filter(Boolean)) {
        printWarning(`plain-crypto-js found in yarn berry cache: ${f}`, f);
      }
    } else {
      printOk('yarn berry cache clean');
    }
  } else {
    printOk('yarn berry cache not found — skipping');
  }

  // 2.8: bun cache
  console.log('  Checking bun cache...');
  if (bunCache) {
    const bunPkg = path.join(bunCache, 'plain-crypto-js@4.2.1');
    if (safeStat(bunPkg)) {
      printWarning(`plain-crypto-js@4.2.1 found in bun cache: ${bunPkg}`, bunPkg);
    } else {
      printOk('bun cache clean');
    }
  } else {
    printOk('bun cache not found — skipping');
  }

  // 2.9 / 2.10: temp dirs and trash dirs
  const systemDirs = [
    ...tempDirs.map(d => ({ path: d, label: 'temp dir' })),
    ...trashDirs.map(d => ({ path: d, label: 'trash dir' })),
  ];
  if (systemDirs.length > 0) {
    console.log('  Checking temp and trash dirs...');
    let systemHit = false;
    for (const { path: dir, label } of systemDirs) {
      const result = safeExec(`find ${JSON.stringify(dir)} -maxdepth 5 -type d \\( -name "plain-crypto-js" -o -name "plain-crypto-js@*" \\) 2>/dev/null`);
      if (result) {
        for (const f of result.split('\n').filter(Boolean)) {
          printHigh(`plain-crypto-js found in ${label}: ${f}`, f);
        }
        systemHit = true;
      }
    }
    if (!systemHit) printOk('Temp and trash dirs clean');
  }

  // 2.11: npm install logs
  console.log('  Checking npm logs...');
  if (!npmLogs) {
    printOk('npm logs not found — skipping');
  } else {
    const patterns = ['plain-crypto-js', ...shasums];
    let logHit = false;
    for (const pat of patterns) {
      const result = safeExec(`grep -r -F -l ${JSON.stringify(pat)} ${JSON.stringify(npmLogs)}`);
      if (result) {
        for (const f of result.split('\n').filter(Boolean)) {
          printWarning(`npm log references ${pat}: ${f}`, f);
        }
        logHit = true;
      }
    }
    if (!logHit) printOk('npm logs clean');
  }

  console.log();

  return {
    nodeVersionDirs,
    globalNodeModules,
    npmCache,
    npxCache,
    pnpmStore,
    yarnClassicCache,
    yarnBerryCache,
    bunCache,
    npmLogs,
    tempDirs,
    trashDirs,
  };
}

function phase3(scanRoots) {
  console.log('[Phase 3] Scanning filesystem...');
  const startTime = Date.now();

  const MB50 = 50 * 1024 * 1024;
  const quotedRoots = scanRoots.map(r => JSON.stringify(r)).join(' ');
  const pruneClause = PRUNE_DIRS.map(d => `-path ${JSON.stringify('*/' + d)} -prune`).join(' -o ');

  function findExec(searchExpr) {
    const cmd = `find -P ${quotedRoots} ${pruneClause} -o ${searchExpr} -print 2>/dev/null`;
    try {
      return execSync(cmd, { encoding: 'utf8', timeout: 120000, maxBuffer: MB50 }).trim();
    } catch (err) {
      if (err.message && err.message.includes('maxBuffer')) {
        printNotice('Phase 3 scan output exceeded buffer limit — scan may be incomplete.');
      }
      return (err.stdout || '').trim();
    }
  }

  // Pass 1: directory search
  console.log('  Scanning for plain-crypto-js directories...');
  const dirOutput = findExec('-type d \\( -name "plain-crypto-js" -o -name "plain-crypto-js@*" \\)');
  if (dirOutput) {
    for (const dir of dirOutput.split('\n').filter(Boolean)) {
      printHigh(`plain-crypto-js directory found: ${dir}`, dir);
      const setupPath = path.join(dir, 'setup.js');
      if (safeStat(setupPath)) {
        const hash = fileSha256(setupPath);
        const confirmed = hash === SILKBELL_SHA256 ? ' (SHA256 confirmed SILKBELL)' : '';
        printCritical(`setup.js payload present${confirmed}: ${dir}`, dir);
      }
    }
  } else {
    printOk('No plain-crypto-js directories found');
  }

  // Pass 2: lockfile search
  console.log('  Scanning lockfiles for compromised versions...');
  const lockOutput = findExec('-type f \\( -name "package-lock.json" -o -name "pnpm-lock.yaml" -o -name "yarn.lock" -o -name "bun.lock" \\)');
  const lockfiles = lockOutput ? lockOutput.split('\n').filter(Boolean) : [];

  const primaryTargets = ['plain-crypto-js', ...Object.keys(MALICIOUS_SHASUMS)];
  let lockfileHit = false;
  for (const lockfile of lockfiles) {
    for (const target of primaryTargets) {
      const hit = safeExec(`grep -F -l ${JSON.stringify(target)} ${JSON.stringify(lockfile)}`);
      if (hit) {
        printWarning(`Lockfile references ${target}: ${lockfile}`, lockfile);
        lockfileHit = true;
      }
    }
  }

  for (const lockfile of lockfiles) {
    for (const ver of ['1.14.1', '0.30.4']) {
      const context = safeExec(`grep -F -B5 -A5 ${JSON.stringify(ver)} ${JSON.stringify(lockfile)}`);
      if (context && context.includes('axios')) {
        printWarning(`Lockfile may reference axios@${ver} (needs verification): ${lockfile}`, lockfile);
        lockfileHit = true;
      }
    }
  }

  if (lockfiles.length === 0) {
    printOk('No lockfiles found in scan roots');
  } else if (!lockfileHit) {
    printOk(`${lockfiles.length} lockfiles scanned — all clean`);
  }

  const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
  console.log(`  Phase 3 completed in ${elapsed}s`);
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
