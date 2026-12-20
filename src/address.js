// address.js — classify and validate every Zcash address type, plus ZIP-320 TEX conversion.
// SPDX-License-Identifier: MIT
import { base58checkDecode, base58checkEncode, bech32decode, bech32encode, bytesToHex } from './encoding.js';
import { decodeUnified } from './ua.js';

const T_PREFIX = {
  '1cb8': ['mainnet', 'p2pkh'], '1cbd': ['mainnet', 'p2sh'],
  '1d25': ['testnet', 'p2pkh'], '1cba': ['testnet', 'p2sh'],
};
const SPROUT_PREFIX = { '169a': 'mainnet', '16b6': 'testnet' };
const SAPLING_HRP = { zs: 'mainnet', ztestsapling: 'testnet', zregtestsapling: 'regtest' };
const TEX_HRP = { tex: 'mainnet', textest: 'testnet' };
const UA_HRP = { u: 'mainnet', utest: 'testnet', uregtest: 'regtest' };
// Strings that look like addresses but are KEYS. Sharing them leaks privacy or funds.
const KEY_HRP = {
  'secret-extended-key-main': ['Sapling extended SPENDING key', 'critical'],
  'secret-extended-key-test': ['Sapling extended SPENDING key (testnet)', 'critical'],
  'secret-extended-key-regtest': ['Sapling extended SPENDING key (regtest)', 'critical'],
  zxviews: ['Sapling extended full VIEWING key', 'high'],
  zxviewtestsapling: ['Sapling extended full VIEWING key (testnet)', 'high'],
  zivks: ['Sapling incoming VIEWING key', 'high'],
  zivktestsapling: ['Sapling incoming VIEWING key (testnet)', 'high'],
  uview: ['Unified full VIEWING key', 'high'], uviewtest: ['Unified full VIEWING key (testnet)', 'high'],
  uivk: ['Unified incoming VIEWING key', 'high'], uivktest: ['Unified incoming VIEWING key (testnet)', 'high'],
};

/**
 * Check a Zcash address string.
 * @returns {{valid:boolean, type?:string, network?:string, shielded?:boolean, receivers?:string[],
 *            payloadHex?:string, warnings:string[], reason?:string}}
 * type: 'transparent-p2pkh' | 'transparent-p2sh' | 'tex' | 'sapling' | 'sprout' | 'unified' | 'key'
 */
export function checkAddress(input) {
  const a = (input ?? '').trim(), warnings = [];
  if (!a) return { valid: false, reason: 'empty', warnings };
  if (/%/.test(a)) return { valid: false, reason: 'percent-encoding is not allowed in an address', warnings };

  // Base58Check: transparent and Sprout
  if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(a) && (a[0] === 't' || a[0] === 'z')) {
    const body = base58checkDecode(a);
    if (body) {
      const pre = bytesToHex(body.slice(0, 2));
      if (body.length === 22 && T_PREFIX[pre]) {
        const [network, kind] = T_PREFIX[pre];
        warnings.push('transparent address: sender, receiver and amount are public on-chain');
        return { valid: true, type: 'transparent-' + kind, network, shielded: false, payloadHex: bytesToHex(body.slice(2)), warnings };
      }
      if (body.length === 66 && SPROUT_PREFIX[pre]) {
        warnings.push('Sprout is deprecated: current wallets cannot send to it');
        return { valid: true, type: 'sprout', network: SPROUT_PREFIX[pre], shielded: true, warnings };
      }
      return { valid: false, reason: `unknown Base58Check prefix ${pre} / length ${body.length}`, warnings };
    }
    if (a[0] === 't' && !/^tex(test)?1/i.test(a)) return { valid: false, reason: 'Base58Check checksum failed (typo?)', warnings };
  }

  const lower = a.toLowerCase(), hrp = lower.slice(0, lower.lastIndexOf('1'));
  if (KEY_HRP[hrp]) {
    const [label, severity] = KEY_HRP[hrp];
    return { valid: false, type: 'key', reason: `this is a ${label}, not an address. Never share it.`, severity, warnings };
  }
  if (UA_HRP[hrp]) {
    try {
      const ua = decodeUnified(a);
      if (ua.kind !== 'address') return { valid: false, reason: 'not a Unified Address', warnings };
      const receivers = ua.items.filter(i => !i.metadata).map(i => i.name);
      if (!receivers.some(r => /Orchard|Sapling/.test(r))) warnings.push('no shielded receiver');
      return { valid: true, type: 'unified', network: ua.network, shielded: receivers.some(r => /Orchard|Sapling/.test(r)), receivers, warnings };
    } catch (e) { return { valid: false, reason: e.message, warnings }; }
  }
  const b = bech32decode(a);
  if (!b) return { valid: false, reason: 'Bech32 checksum failed or invalid characters (typo?)', warnings };
  if (SAPLING_HRP[b.hrp]) {
    if (b.variant !== 'bech32') return { valid: false, reason: 'Sapling addresses use Bech32, not Bech32m', warnings };
    if (b.bytes.length !== 43) return { valid: false, reason: `Sapling payload must be 43 bytes, got ${b.bytes.length}`, warnings };
    return { valid: true, type: 'sapling', network: SAPLING_HRP[b.hrp], shielded: true, payloadHex: bytesToHex(b.bytes), warnings };
  }
  if (TEX_HRP[b.hrp]) {
    if (b.variant !== 'bech32m') return { valid: false, reason: 'TEX addresses (ZIP-320) use Bech32m', warnings };
    if (b.bytes.length !== 20) return { valid: false, reason: `TEX payload must be 20 bytes, got ${b.bytes.length}`, warnings };
    warnings.push('TEX (ZIP-320): pay only from transparent funds; no memo allowed');
    return { valid: true, type: 'tex', network: TEX_HRP[b.hrp], shielded: false, payloadHex: bytesToHex(b.bytes), warnings };
  }
  return { valid: false, reason: `unknown prefix "${b.hrp}"`, warnings };
}

/** ZIP-320: transparent P2PKH address -> TEX address (same pubkey hash). */
export function toTex(tAddr) {
  const c = checkAddress(tAddr);
  if (!c.valid || c.type !== 'transparent-p2pkh') throw new Error('TEX conversion needs a valid transparent P2PKH (t1… / tm…) address');
  const hrp = { mainnet: 'tex', testnet: 'textest' }[c.network];
  return bech32encode(hrp, Uint8Array.from(c.payloadHex.match(/../g).map(h => parseInt(h, 16))), 'bech32m');
}
/** ZIP-320: TEX address -> transparent P2PKH address. */
export function fromTex(tex) {
  const c = checkAddress(tex);
  if (!c.valid || c.type !== 'tex') throw new Error('not a valid TEX address');
  const pre = { mainnet: [0x1c, 0xb8], testnet: [0x1d, 0x25] }[c.network];
  return base58checkEncode(Uint8Array.from([...pre, ...c.payloadHex.match(/../g).map(h => parseInt(h, 16))]));
}
