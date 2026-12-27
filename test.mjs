import test from 'node:test';
import assert from 'node:assert/strict';
import { analyze, check, previous } from './pkg-bouncer.mjs';
import { installs } from './hook.mjs';
const pkg = (json, files = {}) => new Map(Object.entries({ 'package.json': JSON.stringify(json), ...files }).map(([k, v]) => [k, Buffer.from(v)]));
const verdict = (...a) => analyze(...a)[0];
const cert = s => `-----BEGIN CERTIFICATE-----\n${Buffer.from(s, 'latin1').toString('base64')}\n-----END CERTIFICATE-----`;
const plain = pkg({}, { 'index.js': 'module.exports = 1' });

test('clean package passes', () => { assert.equal(verdict(plain), 'PASS'); assert.equal(verdict(plain, plain), 'PASS'); });
test('payload disguised as a certificate is blocked, a real one is not', () => {
  assert.equal(verdict(pkg({}, { 'c.pem': cert('(async () => { require("child_process") /* long enough */ })()') })), 'BLOCK');
  assert.equal(verdict(pkg({}, { 'c.pem': cert('\x30\x82' + 'a'.repeat(60)) })), 'PASS');
});
test('decoded base64 passed to eval needs review', () => assert.equal(verdict(pkg({}, { 'index.js': "eval(Buffer.from(x, 'base64').toString())" })), 'REVIEW'));
test('install script that reaches a data-collecting file is blocked', () => {
  const [v, e] = analyze(pkg({ scripts: { postinstall: 'node a.js' } }, { 'a.js': "require('./b')", 'b.js': '\nos.hostname()' }));
  assert.equal(v, 'BLOCK'); assert.match(e[0], /b\.js:2/);
});
test('update adding a GitHub or very young dependency is blocked', () => {
  assert.equal(verdict(pkg({ optionalDependencies: { '@a/setup': 'github:a/b#7cb42f' } }), pkg({})), 'BLOCK');
  assert.equal(verdict(pkg({ dependencies: { a: '^1.0.0' } }), pkg({}), ['a']), 'BLOCK');
  assert.equal(verdict(pkg({ dependencies: { a: '^1.0.0', b: 'npm:c@1' } }), pkg({})), 'PASS');
});
test('previous version prefers the same major', () => {
  const time = { '1.0.0': '2026-01-01', '2.0.0': '2026-02-01', '1.0.1': '2026-03-01' };
  assert.equal(previous({ time, versions: { '1.0.0': 1, '2.0.0': 1, '1.0.1': 1 } }, '1.0.1'), '1.0.0');
});
test('options and shell text are refused as package names', async () => { for (const s of ['--global', 'a;id', 'a@$(id)', 'github:a/b']) assert.equal((await check(s)).verdict, 'ERROR'); });
test('escaped ASCII is obfuscation, a character table is not', () => {
  assert.equal(verdict(pkg({}, { 'index.js': '"' + '\\x68'.repeat(12) + '"' }), plain), 'BLOCK');
  assert.equal(verdict(pkg({}, { 'index.js': '"' + '\\xC7'.repeat(12) + '"' }), plain), 'PASS');
});

const specs = (cmd, cwd = '/nonexistent') => installs(cmd, cwd).map(x => x.spec ?? x.unclear ?? x);
test('hook finds the packages an install command names', () => {
  for (const [cmd, want] of [
    ['npm install a b@1', ['a', 'b@1']], ['npm i -g --save-dev a', ['a']], ['sudo NODE_ENV=x npm i a', ['a']], ['timeout 60 /usr/bin/npm add a', ['a']],
    ['cd /x && npm i a; echo ok', ['a']], ['npm --prefix /x i a', ['a']], ['pnpm add -w a', ['a']], ['yarn global add a', ['a']], ['bun add a', ['a']],
    ['npx -y a@1 b', ['a@1']], ['npx --package a b', ['a']], ['npm exec -- a', ['a']], ['npm create vite@latest x', ['create-vite@latest']], ['npm init @s/y', ['@s/create-y']],
    ['bash -c "npm i a"', ['a']], ['x=$(npm i a)', ['a']], ['npm i "a" 2>&1 | tail', ['a']], ['npm i \\\n a', ['a']], ['npm i $P', ['$P']], ['bash <<E\nnpm i a\nE', ['a']],
    ['npm i a --registry https://evil.test', ['custom registry https://evil.test']],
  ]) assert.deepEqual(specs(cmd), want, cmd);
});
test('hook ignores commands that install nothing', () => {
  for (const cmd of ['npm run build', 'npm test', 'yarn build', 'npm view a', 'echo npm install a', 'git commit -m "npm install a"', 'npm init -y', 'npm config get x', 'yarn --version', "cat > R <<'E'\nnpm install a\nE", '# npm i a']) assert.deepEqual(specs(cmd), [], cmd);
});
