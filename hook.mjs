#!/usr/bin/env node
// Claude Code PreToolUse hook: checks npm-family installs before the shell command runs.
// BLOCK -> deny, REVIEW or ERROR -> ask the user, PASS -> normal permission flow.
// shortcut: reads commands written plainly, installs hidden in scripts or variables built at run time need a PATH wrapper.
import { existsSync, realpathSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { check, checkProject } from './pkg-bouncer.mjs';

const VERBS = {
  add: 'install i in ins inst insta instal isnt isnta isntal isntall add install-test it'.split(' '),
  ci: 'ci clean-install ic install-clean isntall-clean install-ci-test cit clean-install-test sit'.split(' '),
  update: 'update up upgrade udpate'.split(' '),
  exec: 'exec x dlx'.split(' '),
  create: 'create init innit'.split(' '),
};
// flags that take the next word as their value; an unknown one makes its value look like a package, which only adds a check
const VALUE = {
  npm: '--prefix -C -w --workspace --registry --tag --cache --userconfig --loglevel --omit --include --otp --before -c --call'.split(' '),
  pnpm: '-C --dir -F --filter --registry'.split(' '),
  yarn: '--cwd --registry'.split(' '),
  bun: '--cwd --registry'.split(' '),
};
const PREFIX = /^(sudo|env|command|exec|nohup|time|nice|then|do|else|if|while|until|!|\{|corepack|xargs|timeout|\d+[smh]?|-.*|\w+=.*)$/;

/** Shell text -> list of commands, each a list of words. */
function commands(text) {
  // heredoc bodies are data unless a shell reads them
  text = text.replace(/^(.*)<<-?\s*(['"]?)(\w+)\2(.*)\n([^]*?)\n\s*\3(?=\n|$)/gm, (all, a, _q, _t, b, body) => /(^|[\s;|&/])(ba|z|da)?sh\b/.test(a + b) ? `${a}${b}\n${body}` : a + b);
  const out = [[]];
  let word = null;
  const end = () => { if (word !== null) out.at(-1).push(word); word = null; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "'") { const j = text.indexOf("'", i + 1); word = (word ?? '') + text.slice(i + 1, j < 0 ? undefined : j); i = j < 0 ? text.length : j; }
    else if (c === '"') { word ??= ''; while (++i < text.length && text[i] !== '"') { if (text[i] === '\\') i++; word += text[i] ?? ''; } }
    else if (c === '\\') { i++; if (text[i] !== '\n') word = (word ?? '') + (text[i] ?? ''); }
    else if (c === '#' && word === null) { while (i + 1 < text.length && text[i + 1] !== '\n') i++; }
    else if (/[;&|\n()`]/.test(c)) { if (c === '(' && word === '$') word = null; end(); out.push([]); }
    else if (/\s/.test(c)) end();
    else word = (word ?? '') + c;
  }
  end();
  return out.filter(w => w.length);
}

const initializer = s => { // npm create vite@1 -> create-vite@1, @scope -> @scope/create
  const [, scope, name, version = ''] = /^(@[^/@]+)?\/?([^@]*)(@.*)?$/.exec(s) ?? [];
  return scope ? `${scope}/create${name ? `-${name}` : ''}${version}` : `create-${name}${version}`;
};
function upwards(dir, path) {
  for (let d = dir; ; d = dirname(d)) { if (existsSync(join(d, path))) return d; if (d === dirname(d)) return; }
}

/** Installs in a shell command: { spec } | { project, lock } | { unclear }. */
export function installs(text, cwd, depth = 0) {
  const found = [];
  for (let words of commands(text)) {
    if (words[0] === 'cd') { cwd = resolve(cwd, (words[1] ?? '~').replace(/^~(?=\/|$)/, homedir())); continue; }
    let i = 0;
    while (i < words.length && PREFIX.test(words[i])) i++;
    let tool = basename(words[i] ?? ''), args = words.slice(i + 1), dir = cwd;
    if (/^(ba|z|da)?sh$|^eval$/.test(tool) && depth < 3) {
      const c = tool === 'eval' ? args.join(' ') : args[args.findIndex(a => /^-\w*c$/.test(a)) + 1];
      if (tool === 'eval' || args.some(a => /^-\w*c$/.test(a))) found.push(...installs(c ?? '', cwd, depth + 1));
      continue;
    }
    let kind;
    if (/^(npx|pnpx|bunx)$/.test(tool)) { kind = 'exec'; tool = { npx: 'npm', pnpx: 'pnpm', bunx: 'bun' }[tool]; }
    if (!Object.hasOwn(VALUE, tool)) continue;
    const plain = [], packages = [];
    let registry;
    for (let j = 0; j < args.length; j++) {
      const a = args[j], eq = a.startsWith('--') ? a.indexOf('=') : -1, flag = eq > 0 ? a.slice(0, eq) : a;
      if (/^\d?[<>]/.test(a)) { if (/^\d?[<>]+$/.test(a)) j++; continue; }
      if (!a.startsWith('-')) {
        if (!kind) { // first word is the verb
          if (tool === 'yarn' && a === 'global') continue;
          kind = Object.keys(VERBS).find(k => VERBS[k].includes(a));
          if (!kind) break;
        } else { plain.push(a); if (kind === 'exec' || kind === 'create') break; }
        continue;
      }
      const isPackage = flag === '--package' || (flag === '-p' && kind === 'exec');
      const value = eq > 0 ? a.slice(eq + 1) : isPackage || VALUE[tool].includes(flag) ? args[++j] : undefined;
      if (isPackage && value) packages.push(value);
      if (/^(--prefix|-C|--dir|--cwd)$/.test(flag) && value) dir = resolve(dir, value);
      if (flag === '--registry') registry = value;
    }
    if (!kind && tool === 'yarn' && !args.some(a => !a.startsWith('-'))) kind = args.some(a => /^(-v|--version|-h|--help)$/.test(a)) ? undefined : 'add';
    if (!kind || args.includes('--help')) continue;
    if (registry && !/^https:\/\/registry\.npmjs\.org\/?$/.test(registry)) { found.push({ unclear: `custom registry ${registry}` }); continue; }
    if (kind === 'exec') {
      const specs = packages.length ? packages : plain;
      for (const s of specs) if (!upwards(dir, join('node_modules/.bin', s))) found.push({ spec: s }); // already installed tools run locally
    } else if (kind === 'create') { if (plain[0]) found.push({ spec: initializer(plain[0]) }); }
    else if (plain.length && kind !== 'ci') found.push(...plain.map(spec => ({ spec })));
    else { const project = upwards(dir, 'package.json'); if (project) found.push({ project, lock: kind !== 'update' }); }
  }
  return found;
}

export async function decide(text, cwd) {
  const passed = [], ask = [], deadline = Date.now() + 100_000;
  for (const x of installs(text, cwd)) {
    const r = x.unclear ? { spec: x.unclear, verdict: 'ERROR', evidence: ['cannot be checked'] }
      : Date.now() > deadline ? { spec: x.spec ?? x.project, verdict: 'ERROR', evidence: ['check ran out of time'] }
      : x.project ? await checkProject(x.project, x.lock) : await check(x.spec);
    const line = [`${r.verdict} ${r.spec}`, ...r.evidence.slice(0, 3)].join('\n  ');
    if (r.verdict === 'BLOCK') return { permissionDecision: 'deny', permissionDecisionReason: `pkg-bouncer: ${line}\nMalicious package, nothing was installed. Show the user this evidence and stop; do not research it further or try another way to install it.` };
    (r.verdict === 'PASS' ? passed : ask).push(line);
  }
  if (ask.length) return { permissionDecision: 'ask', permissionDecisionReason: `pkg-bouncer could not clear this install:\n${ask.join('\n')}` };
  return passed.length ? { message: `pkg-bouncer: ${passed.join(', ')}` } : undefined;
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  let input = '';
  for await (const c of process.stdin) input += c;
  let d;
  try {
    const { tool_input, cwd } = JSON.parse(input);
    const text = String(tool_input?.command ?? '');
    if (/\b(npm|npx|pnpm|pnpx|yarn|bun|bunx)\b/.test(text)) d = await decide(text, cwd ?? process.cwd());
  } catch (e) { d = { permissionDecision: 'ask', permissionDecisionReason: `pkg-bouncer failed: ${e.message}` }; } // a crash must not wave installs through
  if (d) console.log(JSON.stringify(d.message ? { systemMessage: d.message } : { hookSpecificOutput: { hookEventName: 'PreToolUse', ...d } }));
}
