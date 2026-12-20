// conformance.js — run the ZIP-321 vectors against zeckit or against ANY other parser (via a command).
// SPDX-License-Identifier: MIT
import { parseURI, formatAmount } from './zip321.js';

/** Check one vector against our own parser. Returns {pass, got, detail}. */
export function checkVector(v, parse = parseURI) {
  let res, err;
  try { res = parse(v.uri); } catch (e) { err = e.message; }
  if (!v.valid) return { pass: !!err, got: err ? 'rejected' : 'accepted', detail: err || 'should have been rejected' };
  if (err) return { pass: false, got: 'rejected', detail: err };
  for (const exp of v.expect || []) {
    const p = res.payments.find(p => p.index === exp.index);
    if (!p) return { pass: false, got: 'accepted', detail: `payment ${exp.index} missing` };
    if (exp.amount != null && (p.amount == null || formatAmount(p.amount) !== exp.amount)) return { pass: false, got: 'accepted', detail: `amount ${p.amount} != ${exp.amount}` };
    for (const k of ['memo', 'label', 'message']) if (exp[k] != null && p[k] !== exp[k]) return { pass: false, got: 'accepted', detail: `${k} mismatch` };
  }
  return { pass: true, got: 'accepted', detail: '' };
}
export function runVectors(vectors, check = checkVector) {
  const results = vectors.map(v => ({ id: v.id, expected: v.valid ? 'accept' : 'reject', why: v.why, ...check(v) }));
  return { results, passed: results.filter(r => r.pass).length, total: results.length };
}
