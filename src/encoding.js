// encoding.js — SHA-256, Base58Check and Bech32/Bech32m (no 90-char limit).
// Dependency-free, works in Node 18+ and browsers. SPDX-License-Identifier: MIT
// ---------- SHA-256 (for base58check of transparent addresses) ----------
const K = new Uint32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
export function sha256(data) {
  const l = data.length, bl = ((l + 9 + 63) >> 6) << 6;
  const m = new Uint8Array(bl); m.set(data); m[l] = 0x80;
  const dv = new DataView(m.buffer); dv.setUint32(bl - 4, (l * 8) >>> 0); dv.setUint32(bl - 8, Math.floor(l / 0x20000000));
  const h = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const w = new Uint32Array(64); const r = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < bl; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = r(w[i-15],7) ^ r(w[i-15],18) ^ (w[i-15] >>> 3), s1 = r(w[i-2],17) ^ r(w[i-2],19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (r(e,6) ^ r(e,11) ^ r(e,25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
      const t2 = ((r(a,2) ^ r(a,13) ^ r(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }
  const out = new Uint8Array(32); const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, h[i]); return out;
}

export function bytesToHex(b) { return [...b].map(x => x.toString(16).padStart(2, '0')).join(''); }

// ---------- Base58Check ----------
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58decode(s) {
  let n = 0n;
  for (const ch of s) { const v = B58.indexOf(ch); if (v < 0) return null; n = n * 58n + BigInt(v); }
  const bytes = []; while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const ch of s) { if (ch === '1') bytes.unshift(0); else break; }
  return new Uint8Array(bytes);
}
export function base58encode(bytes) {
  let n = 0n; for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = ''; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b === 0) s = '1' + s; else break; }
  return s;
}
/** Decode Base58Check; returns payload (without the 4-byte checksum) or null if the checksum fails. */
export function base58checkDecode(s) {
  const raw = base58decode(s); if (!raw || raw.length < 5) return null;
  const body = raw.slice(0, -4), sum = sha256(sha256(body));
  for (let i = 0; i < 4; i++) if (sum[i] !== raw[raw.length - 4 + i]) return null;
  return body;
}
export function base58checkEncode(body) {
  const sum = sha256(sha256(body)); const out = new Uint8Array(body.length + 4);
  out.set(body); out.set(sum.slice(0, 4), body.length); return base58encode(out);
}

// ---------- Bech32 / Bech32m (BIP-173 / BIP-350), length limit removed as Zcash keys are long ----------
const CS = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
function polymod(v) {
  let c = 1;
  for (const x of v) { const b = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; for (let i = 0; i < 5; i++) if ((b >>> i) & 1) c ^= GEN[i]; }
  return c >>> 0;
}
function hrpExpand(hrp) { return [...[...hrp].map(c => c.charCodeAt(0) >> 5), 0, ...[...hrp].map(c => c.charCodeAt(0) & 31)]; }
const CONST = { bech32: 1, bech32m: 0x2bc830a3 };

/** Decode any Bech32/Bech32m string. Returns {hrp, variant, bytes} or null. */
export function bech32decode(str) {
  if (typeof str !== 'string' || (str !== str.toLowerCase() && str !== str.toUpperCase())) return null;
  const s = str.toLowerCase(), p = s.lastIndexOf('1');
  if (p < 1 || p + 7 > s.length) return null;
  const hrp = s.slice(0, p), data = [];
  for (const ch of hrp) { const c = ch.charCodeAt(0); if (c < 33 || c > 126) return null; }
  for (const ch of s.slice(p + 1)) { const v = CS.indexOf(ch); if (v < 0) return null; data.push(v); }
  const pm = polymod([...hrpExpand(hrp), ...data]);
  const variant = pm === CONST.bech32 ? 'bech32' : pm === CONST.bech32m ? 'bech32m' : null;
  if (!variant) return null;
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes) return null;
  return { hrp, variant, bytes: Uint8Array.from(bytes) };
}
export function bech32encode(hrp, bytes, variant = 'bech32m') {
  const data = convertBits([...bytes], 8, 5, true);
  const pm = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ CONST[variant];
  const chk = []; for (let i = 0; i < 6; i++) chk.push((pm >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...chk].map(v => CS[v]).join('');
}
function convertBits(data, from, to, pad) {
  let acc = 0, bits = 0; const out = [], maxv = (1 << to) - 1;
  for (const v of data) { acc = (acc << from) | v; bits += from; while (bits >= to) { bits -= to; out.push((acc >> bits) & maxv); } }
  if (pad) { if (bits > 0) out.push((acc << (to - bits)) & maxv); }
  else if (bits >= from || ((acc << (to - bits)) & maxv)) return null;
  return out;
}
