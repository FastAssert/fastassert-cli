'use strict';
// Tests for the npm launcher (npm/fastassert/bin/fastassert, cli#6). The launcher is what
// `npx fastassert` and the test helper's node_modules/.bin/fastassert run, so it must be
// invisible: the gate's exit code, signals, argv and bytes pass through unchanged. Each test
// builds a real npm-style tree in a temp dir with a fake platform binary (a sh script driven by
// env vars) and runs the launcher with node, as npm would. No dependencies: node:test only.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const LAUNCHER = path.join(__dirname, '..', 'bin', 'fastassert');
const { platformPackage, message } = require(LAUNCHER);
const HOST_PKG = platformPackage(process.platform, process.arch);

const FAKE = `#!/bin/sh
case "$FAKE_MODE" in
  exit) exit "$FAKE_CODE" ;;
  args) for a in "$@"; do printf '[%s]\\n' "$a"; done > "$FAKE_ARGS"; exit 0 ;;
  bytes) printf '\\377\\376out'; printf '\\377err' >&2; exit 0 ;;
  term) kill -TERM $$ ;;
  pipe) kill -PIPE $$ ;;
  sleep) echo $$ > "$FAKE_PID"; exec sleep 30 ;;
esac
exit 99
`;

const roots = [];
test.after(() => { for (const r of roots) fs.rmSync(r, { recursive: true, force: true }); });

function mkTree({ withPlatform = true, wrapperVersion = '1.0.0', platformVersion = '1.0.0' } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fa-launcher-'));
  roots.push(root);
  const nm = path.join(root, 'node_modules');
  const wrap = path.join(nm, 'fastassert');
  fs.mkdirSync(path.join(wrap, 'bin'), { recursive: true });
  fs.copyFileSync(LAUNCHER, path.join(wrap, 'bin', 'fastassert'));
  fs.chmodSync(path.join(wrap, 'bin', 'fastassert'), 0o755);
  fs.writeFileSync(path.join(wrap, 'package.json'), JSON.stringify({ name: 'fastassert', version: wrapperVersion }));
  if (withPlatform) writePlatform(path.join(nm, HOST_PKG), platformVersion);
  return { root, launcher: path.join(wrap, 'bin', 'fastassert') };
}
function writePlatform(dir, version = '1.0.0') {
  fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: HOST_PKG, version }));
  fs.writeFileSync(path.join(dir, 'bin', 'fastassert'), FAKE, { mode: 0o755 });
}
function run(launcher, args, env, nodeArgs = []) {
  return spawnSync(process.execPath, [...nodeArgs, launcher, ...args], { env: { ...process.env, ...env } });
}

test('exit codes 0–4 pass through', { skip: !HOST_PKG }, () => {
  const { launcher } = mkTree();
  for (const code of [0, 1, 2, 3, 4]) {
    const r = run(launcher, [], { FAKE_MODE: 'exit', FAKE_CODE: String(code) });
    assert.equal(r.status, code, `exit ${code}`);
  }
});

test('child killed by SIGTERM: launcher ends by SIGTERM', { skip: !HOST_PKG }, () => {
  const { launcher } = mkTree();
  const r = run(launcher, [], { FAKE_MODE: 'term' });
  assert.equal(r.signal, 'SIGTERM');
});

test('child killed by SIGPIPE exits non-zero', { skip: !HOST_PKG }, () => {
  // Node ignores SIGPIPE, so re-raising it on itself is a no-op; the launcher must still fail.
  const { launcher } = mkTree();
  const r = run(launcher, [], { FAKE_MODE: 'pipe' });
  assert.ok(r.signal === 'SIGPIPE' || r.status === 141, `status ${r.status} signal ${r.signal}`);
});

test('TERM to the launcher reaches the binary', { skip: !HOST_PKG }, async () => {
  const { root, launcher } = mkTree();
  const pidFile = path.join(root, 'pid');
  const child = spawn(process.execPath, [launcher], { env: { ...process.env, FAKE_MODE: 'sleep', FAKE_PID: pidFile }, stdio: 'ignore' });
  const deadline = Date.now() + 5000;
  while (!fs.existsSync(pidFile) || fs.readFileSync(pidFile, 'utf8').trim() === '') {
    if (Date.now() > deadline) assert.fail('fake binary never started');
    await new Promise((r) => setTimeout(r, 20));
  }
  const pid = Number(fs.readFileSync(pidFile, 'utf8').trim());
  const ended = new Promise((resolve) => child.on('exit', (code, signal) => resolve({ code, signal })));
  child.kill('SIGTERM');
  const { signal } = await ended;
  assert.equal(signal, 'SIGTERM');
  const gone = Date.now() + 2000;
  for (;;) {
    try { process.kill(pid, 0); } catch { break; }
    if (Date.now() > gone) { process.kill(pid, 'SIGKILL'); assert.fail(`binary ${pid} outlived the launcher`); }
    await new Promise((r) => setTimeout(r, 20));
  }
});

test('argv is passed literally', { skip: !HOST_PKG }, () => {
  const { root, launcher } = mkTree();
  const argsFile = path.join(root, 'args');
  const r = spawnSync(process.execPath, [launcher, 'a b', '$(touch pwned)', '--', ''],
    { cwd: root, env: { ...process.env, FAKE_MODE: 'args', FAKE_ARGS: argsFile } });
  assert.equal(r.status, 0, String(r.stderr));
  assert.equal(fs.readFileSync(argsFile, 'utf8'), '[a b]\n[$(touch pwned)]\n[--]\n[]\n');
  assert.equal(fs.existsSync(path.join(root, 'pwned')), false);
});

test('stdout and stderr pass through byte for byte', { skip: !HOST_PKG }, () => {
  const { launcher } = mkTree();
  const r = run(launcher, [], { FAKE_MODE: 'bytes' });
  assert.deepEqual(r.stdout, Buffer.from([0xff, 0xfe, 0x6f, 0x75, 0x74]));
  assert.deepEqual(r.stderr, Buffer.from([0xff, 0x65, 0x72, 0x72]));
});

// pnpm: real dirs under node_modules/.pnpm, the platform package a sibling of the wrapper there,
// node_modules/fastassert and node_modules/.bin/fastassert symlinks.
function mkPnpmTree() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fa-launcher-pnpm-'));
  roots.push(root);
  const store = path.join(root, 'node_modules', '.pnpm', 'fastassert@1.0.0', 'node_modules');
  const wrap = path.join(store, 'fastassert');
  fs.mkdirSync(path.join(wrap, 'bin'), { recursive: true });
  fs.copyFileSync(LAUNCHER, path.join(wrap, 'bin', 'fastassert'));
  fs.chmodSync(path.join(wrap, 'bin', 'fastassert'), 0o755);
  fs.writeFileSync(path.join(wrap, 'package.json'), '{"name":"fastassert","version":"1.0.0"}');
  const realPlat = path.join(root, 'node_modules', '.pnpm', 'plat@1.0.0', 'node_modules', HOST_PKG);
  writePlatform(realPlat);
  fs.mkdirSync(path.join(store, '@fastassert'), { recursive: true });
  fs.symlinkSync(realPlat, path.join(store, HOST_PKG));
  fs.symlinkSync(wrap, path.join(root, 'node_modules', 'fastassert'));
  fs.mkdirSync(path.join(root, 'node_modules', '.bin'));
  fs.symlinkSync(path.join('..', 'fastassert', 'bin', 'fastassert'), path.join(root, 'node_modules', '.bin', 'fastassert'));
  return path.join(root, 'node_modules', '.bin', 'fastassert');
}

test('works through a pnpm-style symlinked layout', { skip: !HOST_PKG }, () => {
  const bin = mkPnpmTree();
  const r = run(bin, [], { FAKE_MODE: 'exit', FAKE_CODE: '3' });
  assert.equal(r.status, 3, String(r.stderr));
});

test('works with --preserve-symlinks-main', { skip: !HOST_PKG }, () => {
  const bin = mkPnpmTree();
  const r = run(bin, [], { FAKE_MODE: 'exit', FAKE_CODE: '1' }, ['--preserve-symlinks', '--preserve-symlinks-main']);
  assert.equal(r.status, 1, String(r.stderr));
});

test('missing package on a supported platform names --omit=optional, exit 2', { skip: !HOST_PKG }, () => {
  const { launcher } = mkTree({ withPlatform: false });
  const r = run(launcher, [], {});
  assert.equal(r.status, 2);
  assert.match(String(r.stderr), /^error: platform package /);
  assert.match(String(r.stderr), /--omit=optional/);
  assert.match(String(r.stderr), new RegExp(HOST_PKG.replace('/', '\\/')));
});

// A platform package from another version (hoisted in a monorepo, or left behind by
// --omit=optional) must never run silently: its gate rules are not this version's.
test('a platform package of another version is refused, exit 3', { skip: !HOST_PKG }, () => {
  const { launcher } = mkTree({ wrapperVersion: '0.2.0', platformVersion: '0.1.0' });
  const r = run(launcher, [], { FAKE_MODE: 'exit', FAKE_CODE: '0' });
  assert.equal(r.status, 3, String(r.stderr));
  assert.match(String(r.stderr), /^error: /);
  assert.match(String(r.stderr), /0\.1\.0/);
  assert.match(String(r.stderr), /0\.2\.0/);
});

test('a development wrapper (0.0.0-dev) runs any platform version', { skip: !HOST_PKG }, () => {
  const { launcher } = mkTree({ wrapperVersion: '0.0.0-dev', platformVersion: '0.1.0' });
  const r = run(launcher, [], { FAKE_MODE: 'exit', FAKE_CODE: '0' });
  assert.equal(r.status, 0, String(r.stderr));
});

test('platformPackage and the unsupported message (WSL, v0.1.x)', () => {
  assert.equal(platformPackage('linux', 'x64'), '@fastassert/mcp-cli-linux-x64');
  assert.equal(platformPackage('linux', 'arm64'), '@fastassert/mcp-cli-linux-arm64');
  assert.equal(platformPackage('darwin', 'x64'), '@fastassert/mcp-cli-darwin-x64');
  assert.equal(platformPackage('darwin', 'arm64'), '@fastassert/mcp-cli-darwin-arm64');
  for (const [p, a] of [['win32', 'x64'], ['linux', 'ia32'], ['freebsd', 'x64'], ['darwin', 'ppc64'],
    ['constructor', 'x64'], ['linux', '__proto__'], ['linux', 'amd64'], ['Linux', 'x64']]) {
    assert.equal(platformPackage(p, a), null, `${p}/${a}`);
  }
  const m = message('unsupported', 'win32/x64');
  assert.match(m, /^error: no build for /);
  assert.match(message('missing', 'x'), /^error: platform package x /);
  assert.match(m, /WSL/);
  assert.match(m, /v0\.1\.x/);
  assert.match(m, /win32\/x64/);
});

// cli#105: a binary that cannot be started is reported as an "error: " line, exit 3.
test('a platform binary that cannot run is an error line, exit 3', { skip: !HOST_PKG }, () => {
  const { root, launcher } = mkTree();
  fs.chmodSync(path.join(root, 'node_modules', HOST_PKG, 'bin', 'fastassert'), 0o644);
  const r = run(launcher, [], {});
  assert.equal(r.status, 3, String(r.stderr));
  assert.match(String(r.stderr), /^error: cannot run /);
});
