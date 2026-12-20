// zip321.js — strict ZIP-321 payment request URI builder, parser and linter.
// Amounts are BigInt zatoshi (1 ZEC = 100 000 000 zat), never floats. SPDX-License-Identifier: MIT
import { checkAddress } from './address.js';

const MAX_ZAT = 21_000_000n * 100_000_000n;
const te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true });

export function memoEncode(text) {
  const bytes = te.encode(text);
  if (bytes.length > 512) throw new Error(`memo is ${bytes.length} bytes, max 512`);
  let bin = ''; for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function memoDecode(b64u) {
  if (!/^[A-Za-z0-9_-]*$/.test(b64u)) throw new Error('memo must be base64url without padding');
  if (b64u.length % 4 === 1) throw new Error('memo: impossible base64 length');
  const bin = atob(b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4));
  const bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
  if (bytes.length > 512) throw new Error(`memo is ${bytes.length} bytes, max 512`);
  try { return { text: td.decode(bytes), bytes }; } catch { return { text: null, bytes }; } // binary memos are allowed
}

/** "1.5" -> 150000000n. Up to 8 decimals, max 21M ZEC, leading zeros allowed (ZIP-321). */
export function parseAmount(s) {
  if (typeof s === 'bigint') return s;
  s = String(s);
  if (!/^[0-9]+(\.[0-9]{1,8})?$/.test(s)) throw new Error(`invalid amount "${s}" (digits, optional . and at most 8 decimals)`);
  const [w, f = ''] = s.split('.');
  const z = BigInt(w) * 100_000_000n + BigInt((f + '00000000').slice(0, 8));
  if (z > MAX_ZAT) throw new Error('amount exceeds 21 000 000 ZEC');
  return z;
}
export function formatAmount(z) {
  const w = z / 100_000_000n, f = (z % 100_000_000n).toString().padStart(8, '0').replace(/0+$/, '');
  return f ? `${w}.${f}` : `${w}`;
}
// qchar from ZIP-321 / RFC 3986: unreserved / pct-encoded / allowed-delims / ":" / "@"
const enc = s => [...te.encode(s)].map(b => {
  const c = String.fromCharCode(b);
  return /[A-Za-z0-9\-._~!$'()*+,;:@]/.test(c) ? c : '%' + b.toString(16).toUpperCase().padStart(2, '0');
}).join('');

/**
 * Build a URI. payments: [{address, amount?: string|bigint (ZEC string or zat BigInt), memo?, label?, message?}]
 */
export function buildURI(payments) {
  if (!Array.isArray(payments) || payments.length === 0) throw new Error('at least one payment is required');
  if (payments.length > 9999) throw new Error('max 9999 payments');
  const q = []; let path = '';
  payments.forEach((p, i) => {
    const c = checkAddress(p.address);
    if (!c.valid) throw new Error(`payment ${i + 1}: ${c.reason}`);
    if (p.memo && !c.shielded) throw new Error(`payment ${i + 1}: memo is not allowed for a ${c.type} address`);
    const idx = i === 0 ? '' : '.' + i;
    if (payments.length === 1) path = p.address.trim(); else q.push(`address${idx}=${p.address.trim()}`);
    if (p.amount != null && p.amount !== '') q.push(`amount${idx}=${formatAmount(parseAmount(p.amount))}`);
    if (p.memo) q.push(`memo${idx}=${memoEncode(p.memo)}`);
    if (p.label) q.push(`label${idx}=${enc(p.label)}`);
    if (p.message) q.push(`message${idx}=${enc(p.message)}`);
  });
  return 'zcash:' + path + (q.length ? '?' + q.join('&') : '');
}

const KNOWN = new Set(['address', 'amount', 'memo', 'label', 'message']);

/**
 * Parse and fully validate a ZIP-321 URI. Throws Error with a human reason on any violation.
 * @returns {{payments: Array<{index:number, address, amount?:bigint, memo?, memoBytes?, label?, message?, addressInfo}>, ignored: string[]}}
 */
export function parseURI(uri) {
  if (typeof uri !== 'string') throw new Error('URI must be a string');
  uri = uri.trim();
  if (!/^zcash:/i.test(uri)) throw new Error('missing "zcash:" scheme');
  const rest = uri.slice(6);
  if (rest.startsWith('//')) throw new Error('"//" is not allowed: ZIP-321 URIs have no authority part');
  const qi = rest.indexOf('?');
  const path = qi < 0 ? rest : rest.slice(0, qi), query = qi < 0 ? '' : rest.slice(qi + 1);
  const pays = new Map(), ignored = [];
  const get = k => { if (!pays.has(k)) pays.set(k, { _seen: new Set() }); return pays.get(k); };
  if (path) { const p = get(0); p.address = path; p._seen.add('address'); }
  if (qi >= 0 && query === '') throw new Error('empty query after "?"');
  for (const part of query ? query.split('&') : []) {
    const eq = part.indexOf('=');
    if (eq < 1) throw new Error(`malformed parameter "${part}"`);
    const key = part.slice(0, eq), val = part.slice(eq + 1);
    const m = /^([A-Za-z][A-Za-z0-9+-]*)(?:\.([1-9][0-9]{0,3}))?$/.exec(key);
    if (!m) throw new Error(`invalid parameter name "${key}" (percent-encoding and leading-zero indexes are not allowed)`);
    const name = m[1].toLowerCase(), idx = m[2] ? Number(m[2]) : 0;
    if (!KNOWN.has(name)) {
      if (name.startsWith('req-')) throw new Error(`unknown required parameter "${key}" — URI must be rejected`);
      ignored.push(key); continue;
    }
    const p = get(idx);
    if (p._seen.has(name)) throw new Error(idx === 0 && name === 'address' && path ? 'address given both in the path and as a parameter' : `duplicate parameter "${key}"`);
    p._seen.add(name);
    if (name === 'address') p.address = val;
    else if (name === 'amount') p.amount = parseAmount(val);
    else if (name === 'memo') { const d = memoDecode(val); p.memo = d.text; p.memoBytes = d.bytes; }
    else {
      if (/%(?![0-9A-Fa-f]{2})/.test(val)) throw new Error(`bad percent-encoding in ${key}`);
      p[name] = decodeURIComponent(val);
    }
  }
  if (pays.size === 0) throw new Error('no payment in URI');
  const payments = [];
  for (const [index, p] of [...pays.entries()].sort((a, b) => a[0] - b[0])) {
    const label = index === 0 ? 'address' : `address.${index}`;
    if (!p.address) throw new Error(`missing ${label} for payment ${index}`);
    const info = checkAddress(p.address);
    if (!info.valid) throw new Error(`${label}: ${info.reason}`);
    if (p.memoBytes && !info.shielded) throw new Error(`${label}: memo is not allowed for a ${info.type} address`);
    delete p._seen;
    payments.push({ index, ...p, addressInfo: info });
  }
  return { payments, ignored };
}

/** Non-fatal advice for a valid URI (privacy and UX). */
export function lintURI(uri) {
  const { payments, ignored } = parseURI(uri), out = [];
  const nets = new Set(payments.map(p => p.addressInfo.network));
  if (nets.size > 1) out.push('mixes networks: ' + [...nets].join(' + ') + ' — no wallet can pay this');
  payments.forEach(p => {
    const n = p.index === 0 ? 'payment 0' : `payment ${p.index}`;
    if (p.amount == null) out.push(`${n}: no amount, the payer has to type it`);
    for (const w of p.addressInfo.warnings) out.push(`${n}: ${w}`);
  });
  if (uri.length > 2000) out.push(`URI is ${uri.length} chars, QR may be hard to scan`);
  for (const k of ignored) out.push(`unknown optional parameter "${k}" will be ignored by wallets`);
  return out;
}
