import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText, mask, bip39ChecksumOk } from '../src/secrets.js';
import { bech32encode, base58checkEncode } from '../src/encoding.js';
import { WORDS } from '../src/bip39-english.js';
import fs from 'node:fs';

// All secrets below are generated at runtime from fixed dummy bytes: they guard no funds,
// and the repository itself stays clean for `zeckit scan .`.
const rnd = (n, v) => new Uint8Array(n).fill(v);
const SK = bech32encode('secret-extended-key-main', rnd(169, 1), 'bech32');
const XFVK = bech32encode('zxviewtestsapling', rnd(169, 2), 'bech32');
const WIF = base58checkEncode(Uint8Array.from([0x80, ...rnd(32, 5), 1]));
const SPROUT = base58checkEncode(Uint8Array.from([0xab, 0x36, ...rnd(32, 4)]));
const V = JSON.parse(fs.readFileSync(new URL('./vectors-zip316.json', import.meta.url)));
const UFVK = V.unified_full_viewing_keys.rows[0].unified_fvk;
const SEED12 = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'; // BIP-39 test vector zeckit:allow
const SEED24 = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote'; // BIP-39 test vector zeckit:allow

test('BIP-39 checksum: official test vectors pass, a changed word fails', () => {
  const idx = s => s.split(' ').map(w => WORDS.indexOf(w));
  assert.ok(bip39ChecksumOk(idx(SEED12)));
  assert.ok(bip39ChecksumOk(idx(SEED24)));
  assert.ok(!bip39ChecksumOk(idx(SEED12.replace(/about$/, 'abandon'))));
});

test('finds every secret type in a log, with line numbers', () => {
  const log = [`[info] start`, `key=${SK}`, `fvk: "${XFVK}"`, `ufvk ${UFVK}`, `dumpprivkey -> ${WIF}`, `sprout ${SPROUT}`,
    `seed: 1. ${SEED12.split(' ').join(' ')}`, `backup: ${SEED24}`].join('\n');
  const f = scanText(log);
  assert.deepEqual(f.map(x => x.type), ['sapling-spending-key', 'sapling-viewing-key', 'unified-full-viewing-key', 'wif-private-key', 'sprout-spending-key', 'bip39-seed-phrase', 'bip39-seed-phrase']);
  assert.deepEqual(f.map(x => x.line), [2, 3, 4, 5, 6, 7, 8]);
  assert.equal(f[0].severity, 'critical'); assert.equal(f[1].severity, 'high');
});

test('never prints the secret itself', () => {
  const f = scanText(`x ${SK}`)[0];
  assert.ok(!f.preview.includes(SK.slice(10, -4)));
  assert.equal(mask(SK).length < 40, true);
});

test('no false positives on addresses, normal English or broken checksums', () => {
  const text = `pay ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU
  ${SK.slice(0, -1)}${SK.endsWith('q') ? 'p' : 'q'}
  the quick brown fox can jump over the lazy dog and then we will all go home after lunch today ok
  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon`;
  assert.deepEqual(scanText(text), []);
});

test('allow markers', () => {
  assert.deepEqual(scanText(`${WIF} // zeckit:allow`), []);
  assert.deepEqual(scanText(`// zeckit:allow-file\n${WIF}`), []);
});
