import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { checkAddress, toTex, fromTex } from '../src/address.js';
import { base58checkEncode, bech32encode } from '../src/encoding.js';

const S = 'ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez'; // ZIP-321 example
const T = 'tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU'; // ZIP-321 example
const V = JSON.parse(fs.readFileSync(new URL('./vectors-zip316.json', import.meta.url)));

test('ZIP-321 example addresses are valid', () => {
  assert.equal(checkAddress(S).type, 'sapling');
  assert.equal(checkAddress(S).network, 'testnet');
  assert.equal(checkAddress(T).type, 'transparent-p2pkh');
  assert.equal(checkAddress(T).shielded, false);
});

test('typos are caught by checksums', () => {
  assert.equal(checkAddress(T.slice(0, -1) + 'u').valid, false);
  assert.equal(checkAddress(S.slice(0, -1) + 'q').valid, false);
  assert.equal(checkAddress(S.toUpperCase()).valid, true); // all-caps bech32 is legal
  assert.equal(checkAddress(S.slice(0, 20) + S.slice(20).toUpperCase()).valid, false); // mixed case is not
});

test('ZIP-320 official example: t1 <-> tex', () => {
  assert.equal(toTex('t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC'), 'tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte');
  assert.equal(fromTex('tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte'), 't1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC');
  assert.equal(fromTex(toTex(T)), T);
  const c = checkAddress('tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte');
  assert.equal(c.type, 'tex'); assert.equal(c.shielded, false);
});

test('TEX must be bech32m, 20 bytes', () => {
  const bad = bech32encode('tex', new Uint8Array(20), 'bech32');
  assert.match(checkAddress(bad).reason, /Bech32m/);
  assert.match(checkAddress(bech32encode('tex', new Uint8Array(21))).reason, /20 bytes/);
});

test('P2SH cannot become TEX', () => {
  const p2sh = base58checkEncode(Uint8Array.from([0x1c, 0xba, ...new Uint8Array(20)]));
  assert.equal(checkAddress(p2sh).type, 'transparent-p2sh');
  assert.throws(() => toTex(p2sh), /P2PKH/);
});

test('official ZIP-316 Unified Address vectors decode with receivers', () => {
  for (const row of V.unified_address.rows) {
    const c = checkAddress(row.unified_addr);
    assert.equal(c.valid, true, row.unified_addr);
    assert.equal(c.type, 'unified');
    if (row.sapling_raw_addr) assert.ok(c.receivers.includes('Sapling'));
    if (row.orchard_raw_addr) assert.ok(c.receivers.includes('Orchard'));
  }
});

test('viewing / spending keys are recognised and refused as addresses', () => {
  const uview = V.unified_full_viewing_keys.rows[0].unified_fvk;
  const r = checkAddress(uview);
  assert.equal(r.valid, false); assert.equal(r.type, 'key'); assert.match(r.reason, /Never share/);
  assert.equal(checkAddress(bech32encode('secret-extended-key-test', new Uint8Array(169), 'bech32')).severity, 'critical');
});

test('percent-encoding and junk are rejected', () => {
  assert.equal(checkAddress('%74' + T.slice(1)).valid, false);
  assert.equal(checkAddress('').valid, false);
  assert.equal(checkAddress('hello').valid, false);
});
