import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runVectors } from '../src/conformance.js';
import { base58checkEncode } from '../src/encoding.js';

const CLI = new URL('../bin/zeckit.mjs', import.meta.url).pathname;
const run = (...a) => spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });

test('all ZIP-321 vectors pass against zeckit', () => {
  const V = JSON.parse(fs.readFileSync(new URL('../vectors/zip321.json', import.meta.url))).vectors;
  const r = runVectors(V);
  assert.equal(r.passed, r.total, JSON.stringify(r.results.filter(x => !x.pass)));
  assert.ok(r.total >= 30);
});

test('cli addr / tex / uri', () => {
  assert.match(run('addr', 'tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU').stdout, /valid transparent-p2pkh/);
  assert.equal(run('tex', 't1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC').stdout.trim(), 'tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte');
  const b = run('uri', 'build', '--to', 'tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU', '--amount', '0.5');
  assert.equal(b.stdout.trim(), 'zcash:tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=0.5');
  const p = run('uri', 'parse', 'zcash:tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU?amount=1&memo=aGk');
  assert.equal(p.status, 1); assert.match(p.stdout, /memo is not allowed/);
});

test('cli scan exits 1 on a leaked key and 0 on clean files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zeckit-'));
  fs.writeFileSync(path.join(dir, 'ok.txt'), 'nothing secret here');
  assert.equal(run('scan', dir).status, 0);
  fs.writeFileSync(path.join(dir, 'app.log'), 'wif=' + base58checkEncode(Uint8Array.from([0xef, ...new Uint8Array(32).fill(7), 1])));
  const r = run('scan', dir, '--json');
  assert.equal(r.status, 1);
  assert.equal(JSON.parse(r.stdout).findings[0].type, 'wif-private-key');
});

test('conformance --cmd drives an external parser', () => {
  const r = run('conformance', '--cmd', `${process.execPath} ${new URL('../examples/adapter-template.mjs', import.meta.url).pathname} ${new URL('../src/zip321.js', import.meta.url).pathname} parseURI`, '--json');
  const j = JSON.parse(r.stdout);
  assert.equal(j.passed, j.total);
});
