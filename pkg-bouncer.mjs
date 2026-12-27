#!/usr/bin/env node
// Checks npm packages before they are installed. Package code is read as text in memory, never executed.
// Exit codes: 0 PASS, 1 BLOCK, 2 REVIEW, 3 ERROR (could not check: treat as not safe).
import { gunzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const REGISTRY = 'https://registry.npmjs.org/'; // shortcut: public registry only, add .npmrc registries when private packages are needed
const DAY = 86_400_000;
const MAX_FILE = 40_000_000;

const RULES = {
  exec: /child_process|execSync|spawnSync|\bBun\.spawn/i,
  net: /require\(["'](?:node:)?(?:https?|net|dns|dgram)["']\)|from ?["'](?:node:)?(?:https?|net|dns)["']|\bfetch\(|axios|XMLHttpRequest|curl |wget |Invoke-WebRequest|WebSocket\(/i,
  recon: /os\.hostname\(|os\.userInfo\(|\.hostname\(\)|\bwhoami\b|JSON\.stringify\(process\.env\)|Object\.\w+\(process\.env\)|networkInterfaces\(/i,
  secrets: /\.npmrc|\.ssh\/|id_rsa|\.aws\/credentials|\.git-credentials|Login Data|wallet\.dat|\.config\/solana|\.ethereum|NPM_TOKEN|GITHUB_TOKEN|AWS_SECRET|trufflehog|mnemonic|Local Extension Settings/i,
  exfil: /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org|webhook\.site|pipedream\.net|oast\.(?:fun|pro|live|me|site|online)|oastify\.com|burpcollaborator|interact\.sh|ngrok|requestbin|pastebin\.com|https?:\/\/(?!127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d)/i,
  miner: /stratum\+|xmrig|cryptonight|randomx|moneroocean|supportxmr|nanopool|minexmr/i,
  persist: /CurrentVersion\\{1,2}Run|crontab|LaunchAgents|systemctl|\.bashrc|schtasks/i,
  dyn: /\beval\(|new Function\(|Function\(["']|vm\.runIn|node -e|rundll32/i,
  // hidden text is escaped ASCII; escapes above 0x7f are ordinary character tables (@sentry/cli)
  obf: /(?:\\x[2-7][0-9a-f]){12}|[ \t]{200,}\S/i,
  blob: /["'][A-Za-z0-9+/]{600,}={0,2}["']/,
};
const DECODE = String.raw`(?:["']base64["']|\batob\()`;
const EVAL = String.raw`(?:\beval\(|new Function\(|\bvm\.runIn\w+\(|\._compile\()`;
const DECODE_EVAL = new RegExp(`${DECODE}[^\\0]{0,300}?${EVAL}|${EVAL}[^\\0]{0,120}?${DECODE}`);
const CODE = /\.(js|cjs|mjs|sh|ps1|bat|py|ts)$/;
const URL_DEP = /^(git|github:|gitlab:|bitbucket:|https?:|[\w.-]+\/[\w.-]+(#|$))/;

const clean = s => s.replace(/[^\x20-\x7e]+/g, ' ').replace(/http(s?):\/\//gi, 'hxxp$1://').trim();
function where(file, text, m) {
  const from = Math.max(0, m.index - 40);
  return `${clean(file)}:${text.slice(0, m.index).split('\n').length}: ${clean(text.slice(from, m.index + 110))}`;
}

const cache = new Map();
/** Map of rule name -> evidence for one file. */
export function caps(file, buf) {
  const key = createHash('sha1').update(file).update('\0').update(buf).digest('hex');
  if (cache.has(key)) return cache.get(key);
  const text = buf.toString('latin1'), out = new Map();
  for (const [name, re] of Object.entries(RULES)) {
    const m = re.exec(text);
    if (m) out.set(name, where(file, text, m));
  }
  const names = [...text.slice(0, 1_000_000).matchAll(/_0x[0-9a-f]{4,6}/gi)];
  if (names.length >= 30) out.set('obf', where(file, text, names[0]));
  const d = DECODE_EVAL.exec(text);
  if (d) out.set('decode+eval', where(file, text, d));
  cache.set(key, out);
  return out;
}

function fakeCert(files) {
  for (const [file, buf] of files) {
    if (!buf.includes('-----BEGIN CERTIFICATE-----')) continue;
    for (const [, body] of buf.toString('latin1').matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END/g)) {
      const der = Buffer.from(body, 'base64');
      // every real X.509 certificate starts with a DER SEQUENCE byte
      if (der.length > 40 && der[0] !== 0x30) return `${clean(file)}: not a certificate, decodes to: ${clean(der.toString('latin1', 0, 160))}`;
    }
  }
}

const pkgJson = files => { try { return JSON.parse(files.get('package.json').toString().replace(/^\ufeff/, '')); } catch { return {}; } };
const depsOf = files => { const j = pkgJson(files); return { ...j.dependencies, ...j.optionalDependencies }; };
const codeOf = files => [...files].filter(([f]) => CODE.test(f) && !f.endsWith('.d.ts'));
function hooksOf(files) {
  const s = pkgJson(files).scripts ?? {};
  return Object.fromEntries(['preinstall', 'install', 'postinstall'].filter(k => s[k]).map(k => [k, String(s[k])]));
}
/** Files an install hook runs, following local requires. */
function hookFiles(files) {
  const cmd = Object.values(hooksOf(files)).join(' ');
  if (!cmd) return [];
  const words = new Set(cmd.split(/[\s"'=;&|]+/).map(w => w.split('/').pop()));
  const todo = [...files.keys()].filter(f => { const b = f.split('/').pop(); return words.has(b) || words.has(b.replace(/\.[cm]?js$/, '')); });
  if (/node \.?\/?(\s|$|&)/.test(cmd)) todo.push('index.js');
  const seen = new Map([['package.json (install script)', Buffer.from(cmd)]]);
  while (todo.length && seen.size < 26) {
    const f = todo.pop();
    if (seen.has(f) || !files.has(f)) continue;
    const buf = files.get(f), dir = f.includes('/') ? f.slice(0, f.lastIndexOf('/') + 1) : '';
    seen.set(f, buf);
    for (const [, r] of buf.toString('latin1', 0, 500_000).matchAll(/(?:require\(|from |import )["']\.\/([\w./-]+)/g)) todo.push(...['', '.js', '.mjs', '.cjs'].map(x => dir + r + x));
  }
  return [...seen];
}
function merge(entries) {
  const out = new Map();
  for (const [f, b] of entries) for (const [k, v] of caps(f, b)) if (!out.has(k)) out.set(k, v);
  return out;
}
const pick = (map, ...names) => names.filter(n => map.has(n)).map(n => `[${n}] ${map.get(n)}`);

/** Verdict from one version alone. */
function single(files) {
  const hooks = Object.entries(hooksOf(files)), hook = merge(hookFiles(files)), all = merge(codeOf(files));
  let e = all.has('miner') && all.has('exec') ? pick(all, 'miner', 'exec') : pick(hook, 'exfil', 'secrets', 'recon', 'persist', 'miner', 'obf');
  if (e.length) return ['BLOCK', e];
  if (all.has('exfil') && (all.has('recon') || all.has('secrets'))) return ['BLOCK', pick(all, 'exfil', 'recon', 'secrets')];
  e = [...hooks.map(([k, v]) => `[install script] ${k}: ${clean(v)}`), ...urlDeps(files).map(d => `[non-registry dependency] ${clean(d)}`), ...pick(all, 'obf', 'exfil', 'decode+eval')];
  return e.length ? ['REVIEW', e] : ['PASS', []];
}
const urlDeps = files => Object.entries(depsOf(files)).filter(([, v]) => URL_DEP.test(v)).map(([k, v]) => `${k}: ${v}`);

/** Verdict from what changed since the previous version. */
function delta(files, old, youngDeps) {
  const base = merge(codeOf(old)), added = new Map(), oldCode = codeOf(old).length, newCode = codeOf(files);
  let obfFile, bigFile;
  for (const [f, b] of newCode) {
    if (old.get(f)?.equals(b)) continue;
    const c = caps(f, b);
    for (const [k, v] of c) if (!base.has(k) && !added.has(k)) added.set(k, v);
    if (c.has('obf') && !(old.has(f) && caps(f, old.get(f)).has('obf'))) obfFile ??= c.get('obf');
    if (b.length > 150_000 && !old.has(f) && newCode.length - oldCode <= 3 && b.toString('latin1').split('\n').some(l => l.length > 100_000)) bigFile ??= `${clean(f)}: new ${b.length}-byte single-line file`;
  }
  const oldUrl = new Set(urlDeps(old).map(d => d.split(': ')[0]));
  const newUrl = urlDeps(files).filter(d => !oldUrl.has(d.split(': ')[0]));
  const hn = hooksOf(files), ho = hooksOf(old), hookNew = Object.keys(hn).filter(k => !ho[k]);
  const hookLine = Object.entries(hn).filter(([k, v]) => ho[k] !== v).map(([k, v]) => `[new install script] ${k}: ${clean(v)}`);
  const hookOld = merge(hookFiles(old)), hookAdded = new Map([...merge(hookFiles(files))].filter(([k]) => !hookOld.has(k)));
  const strong = [
    ...youngDeps.map(d => `[new dependency, itself under 30 days old] ${d}`),
    ...newUrl.map(d => `[new non-registry dependency] ${clean(d)}`),
    ...(obfFile ? [`[new obfuscated code] ${obfFile}`] : []),
    ...pick(added, 'miner', 'exfil'),
  ];
  if (strong.length) return ['BLOCK', strong];
  const risky = pick(added, 'secrets', 'recon', 'persist', 'exec', 'net', 'dyn', 'blob'), big = bigFile ? [`[new bundled file] ${bigFile}`] : [];
  if (hookNew.length && (added.size || bigFile || hookAdded.size)) return ['BLOCK', [...hookLine, ...pick(hookAdded, 'secrets', 'recon', 'exec', 'net', 'dyn', 'blob'), ...risky, ...big]];
  if (risky.length >= 2) return ['BLOCK', risky];
  const weak = [...hookLine, ...pick(added, 'secrets', 'recon', 'persist', 'dyn', 'blob', 'exec', 'decode+eval'), ...big];
  return weak.length ? ['REVIEW', weak] : ['PASS', []];
}

/** files and old are Map(path -> Buffer); old is null for a first release. */
export function analyze(files, old = null, youngDeps = []) {
  const cert = fakeCert(files);
  if (cert) return ['BLOCK', [`[disguised payload] ${cert}`]];
  const huge = codeOf(files).find(([, b]) => b.length > MAX_FILE);
  if (huge) return ['REVIEW', [`[too large to scan] ${clean(huge[0])}`]];
  const alone = single(files);
  if (!old) return alone;
  const d = delta(files, old, youngDeps);
  // long-standing behaviour of established packages (cypress, pnpm) looks like this, so it is not enough to block
  return d[0] === 'PASS' && alone[0] === 'BLOCK' ? ['REVIEW', alone[1]] : d;
}

export function untar(tgz) {
  const t = gunzipSync(tgz, { maxOutputLength: 600_000_000 }), files = new Map();
  let long;
  for (let p = 0; p + 512 <= t.length && t[p];) {
    const str = (a, n) => t.toString('utf8', p + a, p + a + n).replace(/\0[^]*$/, '');
    const size = parseInt(str(124, 12).trim() || '0', 8), type = str(156, 1), body = t.subarray(p + 512, p + 512 + size);
    if (!Number.isSafeInteger(size) || size < 0) throw new Error('unreadable tar archive');
    if (type === 'x') long = /\d+ path=([^\n]+)\n/.exec(body.toString())?.[1];
    else if (type === 'L') long = body.toString().replace(/\0[^]*$/, '');
    else {
      const name = long ?? (str(257, 5) === 'ustar' && str(345, 155) ? `${str(345, 155)}/${str(0, 100)}` : str(0, 100));
      if (type === '' || type === '0') files.set(name.slice(name.indexOf('/') + 1), body);
      long = undefined;
    }
    p += 512 + Math.ceil(size / 512) * 512;
  }
  if (!files.has('package.json')) throw new Error('archive has no package.json');
  return files;
}

async function http(url, body) {
  const r = await fetch(url, { signal: AbortSignal.timeout(60_000), ...(body && { method: 'POST', body: JSON.stringify(body) }) });
  if (!r.ok) throw new Error(`${new URL(url).host} answered ${r.status} for ${new URL(url).pathname}`);
  return r;
}
const packument = async name => (await http(REGISTRY + name.replace('/', '%2f'))).json();
const tarball = async (doc, v) => untar(Buffer.from(await (await http(doc.versions[v].dist.tarball)).arrayBuffer()));

/** First known-malware record among [name, version] pairs, or undefined. */
export async function knownMalware(pairs) {
  let queries = pairs.map(([name, version]) => ({ package: { name, ecosystem: 'npm' }, version }));
  while (queries.length) {
    const next = [];
    for (let i = 0; i < queries.length; i += 500) {
      const part = queries.slice(i, i + 500), { results } = await (await http('https://api.osv.dev/v1/querybatch', { queries: part })).json();
      if (results?.length !== part.length) throw new Error('unexpected OSV answer');
      for (const [j, r] of results.entries()) {
        for (const v of r.vulns ?? []) {
          if (!v.id.startsWith('MAL-')) continue;
          const d = await (await http(`https://api.osv.dev/v1/vulns/${v.id}`)).json();
          if (!d.withdrawn) return { pkg: `${part[j].package.name}@${part[j].version}`, id: v.id, text: clean(`${d.summary ?? ''}. ${(d.details ?? '').split('\n---')[0]}`).slice(0, 400) };
        }
        if (r.next_page_token) next.push({ ...part[j], page_token: r.next_page_token });
      }
    }
    queries = next;
  }
}

const lockedPackages = file => Object.entries(JSON.parse(readFileSync(file, 'utf8')).packages ?? {})
  .filter(([p, v]) => p.includes('node_modules/') && v.version && !v.link)
  .map(([p, v]) => [v.name ?? p.slice(p.lastIndexOf('node_modules/') + 13), v.version, p]);

/** Exact versions npm would install, resolved without installing anything. */
function resolveTree(specs, manifest = { private: true }) {
  const dir = mkdtempSync(join(tmpdir(), 'pkg-bouncer-'));
  try {
    writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest));
    const win = process.platform === 'win32';
    const r = spawnSync(win ? 'npm.cmd' : 'npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', '--', ...specs], { cwd: dir, encoding: 'utf8', timeout: 60_000, shell: win });
    if (r.status !== 0) throw new Error(`npm could not resolve ${specs.join(' ') || 'package.json'}: ${clean(r.stderr || String(r.error)).slice(0, 200)}`);
    return lockedPackages(join(dir, 'package-lock.json'));
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

export function previous(doc, version) {
  const at = v => Date.parse(doc.time[v]);
  const older = Object.keys(doc.versions).filter(v => v !== version && !v.includes('-') && at(v) < at(version));
  const same = older.filter(v => v.split('.')[0] === version.split('.')[0]);
  return (same.length ? same : older).sort((a, b) => at(b) - at(a))[0];
}

/** Rules on the published files of one version. */
export async function inspect(doc, version) {
  const files = await tarball(doc, version), prev = previous(doc, version);
  const old = prev ? await tarball(doc, prev) : null, young = [];
  if (old) for (const d of Object.keys(depsOf(files)).filter(d => !(d in depsOf(old)))) {
    const created = await packument(d).then(p => p.time.created, () => null); // unknown names fail in resolveTree
    if (created && Date.parse(doc.time[version]) - Date.parse(created) < 30 * DAY) young.push(d);
  }
  const res = analyze(files, old, young);
  if (res[0] === 'PASS' && Date.now() - Date.parse(doc.time.created) < 30 * DAY) return ['REVIEW', [`[new package] first published ${doc.time.created.slice(0, 10)}`]];
  return res;
}

async function blockKnown(spec, pairs) {
  const k = await knownMalware(pairs);
  return k && { spec, verdict: 'BLOCK', evidence: [`[known malware] ${k.pkg} ${k.id}: ${k.text}`, `https://osv.dev/vulnerability/${k.id}`] };
}

/** Everything a plain `npm install` in dir would install, matched against known malware only. */
export async function checkProject(dir, useLock = true) {
  const spec = `project ${dir}`;
  try {
    const lock = join(dir, 'package-lock.json');
    let tree = useLock && existsSync(lock) ? lockedPackages(lock) : [];
    if (!tree.length) {
      const { dependencies, devDependencies, optionalDependencies, overrides } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
      tree = resolveTree([], { private: true, dependencies, devDependencies, optionalDependencies, overrides });
    }
    return await blockKnown(spec, tree) ?? { spec, verdict: 'PASS', evidence: [], note: `${tree.length} package(s) checked against known malware` };
  } catch (e) { return { spec, verdict: 'ERROR', evidence: [clean(e.message)] }; }
}

export async function check(spec) {
  const m = /^((?:@[\w~.][\w~.-]*\/)?[\w~.][\w~.-]*)(?:@([\w.^~*+-]+))?$/.exec(spec);
  if (!m) return { spec, verdict: 'ERROR', evidence: ['only registry packages are supported: name, name@version or name@range'] };
  const name = m[1];
  const malware = pairs => blockKnown(spec, pairs);
  try {
    let version = m[2] ?? 'latest', doc, tree;
    if (!/^\d+\.\d+\.\d+/.test(version)) {
      doc = await packument(name);
      version = Object.hasOwn(doc['dist-tags'], version) ? doc['dist-tags'][version] : undefined;
      if (!version) { tree = resolveTree([spec]); version = tree.find(t => t[2] === `node_modules/${name}`)[1]; }
    }
    const id = `${name}@${version}`, hit = await malware([[name, version]]);
    if (hit) return hit;
    doc ??= await packument(name);
    if (!doc.versions?.[version]) return { spec: id, verdict: 'ERROR', evidence: ['this version is not in the registry (it may have been removed)'] };
    const [verdict, evidence] = await inspect(doc, version);
    if (verdict === 'BLOCK') return { spec: id, verdict, evidence };
    tree ??= resolveTree([id]);
    // shortcut: dependencies are matched against known malware only, scan their files too if this misses one
    return await malware(tree) ?? { spec: id, verdict, evidence, note: `${tree.length} package(s) checked against known malware` };
  } catch (e) { return { spec, verdict: 'ERROR', evidence: [clean(e.message)] }; }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const specs = process.argv.slice(2);
  if (!specs.length) { console.error('Usage: pkg-bouncer <package>[@version] ...'); process.exit(3); }
  const code = { PASS: 0, BLOCK: 1, REVIEW: 2, ERROR: 3 };
  let exit = 0;
  for (const s of specs) {
    const r = await check(s);
    console.log(`${r.verdict} ${r.spec}${r.verdict === 'PASS' ? ` (${r.note})` : ''}`);
    for (const e of r.evidence.slice(0, 3)) console.log(`  ${e}`);
    if (r.verdict === 'BLOCK') { exit = 1; break; } // proven malicious: evidence shown, nothing left to look for
    exit = Math.max(exit, code[r.verdict]);
  }
  process.exitCode = exit;
}
