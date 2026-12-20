// qr.js — QR codes for ZIP-321 URIs: terminal (Unicode half blocks) and SVG. SPDX-License-Identifier: MIT
import qrcode from '../vendor/qrcode.mjs';

function make(text) { const q = qrcode(0, 'M'); q.addData(text, 'Byte'); q.make(); return q; }
export function qrTerminal(text) {
  const q = make(text), n = q.getModuleCount(), dark = (r, c) => r >= 0 && c >= 0 && r < n && c < n && q.isDark(r, c);
  const rows = [];
  for (let r = -2; r < n + 2; r += 2) {
    let s = '';
    for (let c = -2; c < n + 2; c++) { const t = dark(r, c), b = dark(r + 1, c); s += t && b ? ' ' : t ? '▄' : b ? '▀' : '█'; }
    rows.push(s);
  }
  return rows.join('\n');
}
export function qrSvg(text, cell = 6) {
  const q = make(text), n = q.getModuleCount(), size = (n + 8) * cell; let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) d += `M${(c + 4) * cell} ${(r + 4) * cell}h${cell}v${cell}h-${cell}z`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}"><rect width="100%" height="100%" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
