// secrets.js — find Zcash secrets in text: spending keys, viewing keys, WIF private keys, BIP-39 seed phrases.
// Every candidate is checksum-verified, so random text almost never triggers. Findings are always masked.
// SPDX-License-Identifier: MIT
import { bech32decode, base58checkDecode, sha256, bytesToHex } from './encoding.js';
import { bech32mDecodeLong } from './ua.js';
import { WORDS } from './bip39-english.js';

const BECH_KEYS = [
  ['secret-extended-key-main', 'sapling-spending-key', 'critical', 'Sapling spending key: anyone with it can SPEND the funds'],
  ['secret-extended-key-test', 'sapling-spending-key', 'critical', 'Sapling spending key (testnet)'],
  ['secret-extended-key-regtest', 'sapling-spending-key', 'critical', 'Sapling spending key (regtest)'],
  ['zxviews', 'sapling-viewing-key', 'high', 'Sapling full viewing key: reveals all incoming AND outgoing transactions'],
  ['zxviewtestsapling', 'sapling-viewing-key', 'high', 'Sapling full viewing key (testnet)'],
  ['zivks', 'sapling-incoming-viewing-key', 'high', 'Sapling incoming viewing key: reveals all incoming transactions'],
  ['zivktestsapling', 'sapling-incoming-viewing-key', 'high', 'Sapling incoming viewing key (testnet)'],
  ['uview', 'unified-full-viewing-key', 'high', 'Unified full viewing key: reveals the whole transaction history'],
  ['uviewtest', 'unified-full-viewing-key', 'high', 'Unified full viewing key (testnet)'],
  ['uivk', 'unified-incoming-viewing-key', 'high', 'Unified incoming viewing key: reveals all incoming transactions'],
  ['uivktest', 'unified-incoming-viewing-key', 'high', 'Unified incoming viewing key (testnet)'],
];
const BECH_RE = new RegExp(`(?<![a-z0-9-])(${BECH_KEYS.map(k => k[0]).sort((a, b) => b.length - a.length).join('|')})1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{30,}`, 'gi');
const B58_RE = /(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{49,53}(?![1-9A-HJ-NP-Za-km-z])/g;
const WORDSET = new Map(WORDS.map((w, i) => [w, i]));
export const SEVERITY = { info: 0, low: 1, high: 2, critical: 3 };

export function mask(s) { return s.length <= 16 ? '*'.repeat(s.length) : `${s.slice(0, 10)}…${s.slice(-4)} (${s.length} chars)`; }

function lineCol(text, idx) {
  let line = 1, last = -1;
  for (let i = text.indexOf('\n'); i !== -1 && i < idx; i = text.indexOf('\n', i + 1)) { line++; last = i; }
  return { line, col: idx - last };
}

/** BIP-39 checksum check for a list of word indexes (12/15/18/21/24 words). */
export function bip39ChecksumOk(idxs) {
  const n = idxs.length; if (![12, 15, 18, 21, 24].includes(n)) return false;
  let bits = 0n; for (const i of idxs) bits = (bits << 11n) | BigInt(i);
  const cs = BigInt(n / 3), entBits = BigInt(n * 11) - cs;
  const ent = bits >> cs, check = bits & ((1n << cs) - 1n);
  const bytes = new Uint8Array(Number(entBits / 8n));
  for (let i = bytes.length - 1, e = ent; i >= 0; i--, e >>= 8n) bytes[i] = Number(e & 0xffn);
  return BigInt(sha256(bytes)[0] >> (8 - Number(cs))) === check;
}

/**
 * Scan text. Returns [{type, severity, message, line, col, preview}]. preview is masked, never the secret.
 * A line containing "zeckit:allow" is skipped; "zeckit:allow-file" in the first 5 lines skips the file.
 */
export function scanText(text) {
  if (text.split('\n', 5).some(l => l.includes('zeckit:allow-file'))) return [];
  const out = [], seen = new Set();
  const lines = text.split('\n');
  const allowed = idx => lines[lineCol(text, idx).line - 1].includes('zeckit:allow');
  const push = (idx, len, type, severity, message, raw) => {
    if (seen.has(idx) || allowed(idx)) return; seen.add(idx);
    out.push({ type, severity, message, ...lineCol(text, idx), preview: raw ? mask(raw) : `${len} words` });
  };

  for (const m of text.matchAll(BECH_RE)) {
    const s = m[0], hrp = m[1].toLowerCase();
    const k = BECH_KEYS.find(k => k[0] === hrp);
    let ok = !!bech32decode(s);
    if (!ok) { try { bech32mDecodeLong(s); ok = true; } catch { ok = false; } }
    if (ok) push(m.index, s.length, k[1], k[2], k[3], s);
  }
  for (const m of text.matchAll(B58_RE)) {
    const body = base58checkDecode(m[0]); if (!body) continue;
    const pre = bytesToHex(body.slice(0, 2));
    if ((body[0] === 0x80 || body[0] === 0xef) && (body.length === 33 || (body.length === 34 && body[33] === 1)))
      push(m.index, m[0].length, 'wif-private-key', 'critical', 'Transparent private key (WIF, zcashd dumpprivkey format): anyone with it can SPEND', m[0]);
    else if ((pre === 'ab36' || pre === 'ac08') && body.length === 34)
      push(m.index, m[0].length, 'sprout-spending-key', 'critical', 'Sprout spending key', m[0]);
  }
  // BIP-39 seed phrases: runs of wordlist words separated by spaces, commas, numbers or quotes
  const toks = [...text.matchAll(/[A-Za-z]+/g)];
  let run = [];
  const flush = () => {
    for (let i = 0; i < run.length; i++) for (const n of [24, 21, 18, 15, 12]) {
      if (i + n > run.length) continue;
      const w = run.slice(i, i + n);
      if (bip39ChecksumOk(w.map(t => t.i))) {
        push(w[0].idx, n, 'bip39-seed-phrase', 'critical', `BIP-39 seed phrase (${n} words, checksum valid): full control of the wallet`);
        i += n - 1; break;
      }
    }
    run = [];
  };
  let prevEnd = -1;
  for (const t of toks) {
    const w = t[0].toLowerCase(), i = WORDSET.get(w);
    const gap = prevEnd < 0 ? '' : text.slice(prevEnd, t.index);
    if (i === undefined || t[0] !== w || (run.length && !/^[\s,;"'`\d.)\-\]\[:]{1,12}$/.test(gap))) { flush(); if (i === undefined || t[0] !== w) { prevEnd = -1; continue; } }
    run.push({ i, idx: t.index }); prevEnd = t.index + t[0].length;
  }
  flush();
  return out.sort((a, b) => a.line - b.line || a.col - b.col);
}
