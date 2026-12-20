import test from 'node:test';
import assert from 'node:assert/strict';
import { buildURI, parseURI, lintURI, parseAmount, formatAmount, memoEncode, memoDecode } from '../src/zip321.js';

const S = 'ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez';
const T = 'tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU';

test('builds the exact ZIP-321 "valid example 1" URI', () => {
  assert.equal(buildURI([{ address: S, amount: '1', memo: 'This is a simple memo.', message: 'Thank you for your purchase' }]),
    `zcash:${S}?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg&message=Thank%20you%20for%20your%20purchase`);
});

test('amounts are exact BigInt zatoshi', () => {
  assert.equal(parseAmount('0.00000001'), 1n);
  assert.equal(parseAmount('050'), 5_000_000_000n);
  assert.equal(formatAmount(parseAmount('123.45600000')), '123.456');
  assert.equal(formatAmount(parseAmount('0.1')) , '0.1');
  for (const bad of ['1e3', '-1', '1.', '.5', '0.123456789', '21000000.00000001', '1,5']) assert.throws(() => parseAmount(bad), bad);
});

test('memo round trip, unicode, 512-byte limit, binary memo', () => {
  assert.equal(memoDecode(memoEncode('Заказ №42 ✨')).text, 'Заказ №42 ✨');
  assert.throws(() => memoEncode('a'.repeat(513)), /512/);
  assert.equal(memoDecode(memoEncode('a'.repeat(512))).bytes.length, 512);
  assert.equal(memoDecode('_w').text, null); // 0xff is not UTF-8 but still a legal memo
});

test('multi-payment build/parse round trip keeps everything', () => {
  const uri = buildURI([{ address: S, amount: '0.25', memo: 'Оплата', label: 'СТО & Ко' }, { address: T, amount: 0n }]);
  const { payments } = parseURI(uri);
  assert.equal(payments.length, 2);
  assert.equal(payments[0].memo, 'Оплата'); assert.equal(payments[0].label, 'СТО & Ко');
  assert.equal(payments[1].amount, 0n);
});

test('builder refuses unsafe input', () => {
  assert.throws(() => buildURI([{ address: T, memo: 'hi' }]), /memo is not allowed/);
  assert.throws(() => buildURI([{ address: T.slice(0, -1) + 'u' }]), /checksum/);
  assert.throws(() => buildURI([]), /at least one/);
});

test('lint warns about privacy and missing amounts', () => {
  const l = lintURI(`zcash:?address=${T}&address.1=${S}&amount.1=1&x-ref=7`);
  assert.ok(l.some(s => /public on-chain/.test(s)));
  assert.ok(l.some(s => /no amount/.test(s)));
  assert.ok(l.some(s => /x-ref/.test(s)));
});

test('case-insensitive scheme, parameter names are case-insensitive', () => {
  assert.equal(parseURI(`ZCASH:${T}?AMOUNT=1`).payments[0].amount, 100_000_000n);
});
