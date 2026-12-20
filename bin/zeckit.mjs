#!/usr/bin/env node
// zeckit CLI. SPDX-License-Identifier: MIT
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { checkAddress, toTex, fromTex, buildURI, parseURI, lintURI, formatAmount, scanText, SEVERITY, runVectors, checkVector, qrTerminal, qrSvg } from '../src/index.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const tty = process.stdout.isTTY;
const c = (code, s) => (!process.env.NO_COLOR && (tty || process.env.FORCE_COLOR) ? `\x1b[${code}m${s}\x1b[0m` : s);
const green = s => c(32, s), red = s => c(31, s), yellow = s => c(33, s), dim = s => c(2, s), bold = s => c(1, s);
const [cmd, ...args] = process.argv.slice(2);
const flag = n => args.includes(n);
const opt = n => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
const opts = n => args.flatMap((a, i) => (a === n ? [args[i + 1]] : []));
const json = flag('--json');
const out = o => console.log(JSON.stringify(o, (k, v) => (typeof v === 'bigint' ? formatAmount(v) : v), 2));

const HELP = `zeckit — Zcash developer toolkit (ZIP-316 / ZIP-320 / ZIP-321 + secret scanner)

  zeckit addr <address>...            validate & explain any Zcash address (t, z, u, tex, sprout)
  zeckit tex <t-address|tex-address>  convert P2PKH <-> TEX (ZIP-320)
  zeckit uri build --to <addr> [--amount 1.5] [--memo text] [--label L] [--message M] [--to ...]
  zeckit uri parse <uri>              strict ZIP-321 parse + privacy lint
  zeckit qr <uri> [--svg file.svg]    QR code in the terminal or as SVG
  zeckit scan [paths...|-]            find leaked spending keys, viewing keys, WIF keys, seed phrases
         [--min high|critical] [--json] [--no-ignore]
         exit code 1 if anything is found (CI / pre-commit); .zeckitignore lists public test fixtures
  zeckit conformance [--cmd "<parser command>"] [--json]
         run ${'33'} ZIP-321 vectors against zeckit, or against ANY parser:
         the command gets the URI as its last argument; exit 0 = accepted, non-zero = rejected
Options: --json for machine-readable output. No network access, no keys needed.`;

function printAddr(a) {
  const r = checkAddress(a);
  if (json) return out({ address: a, ...r }), r.valid;
  if (r.valid) {
    console.log(`${green('✔ valid')} ${bold(r.type)} · ${r.network} · ${r.shielded ? green('shielded') : yellow('not shielded')}`);
    if (r.receivers) console.log(`  receivers: ${r.receivers.join(', ')}`);
  } else console.log(`${red('✘ invalid')} ${r.reason}`);
  for (const w of r.warnings) console.log(`  ${yellow('!')} ${w}`);
  return r.valid;
}

// .zeckitignore (like .gitignore, for public test fixtures only): one pattern per line, * matches anything.
// Patterns are read from the scanned directory (or the current directory for single files) and match paths relative to it.
function loadIgnore(dir) {
  const f = path.join(dir, '.zeckitignore'), pats = [];
  if (!flag('--no-ignore') && fs.existsSync(f)) for (const l of fs.readFileSync(f, 'utf8').split('\n').map(x => x.trim())) if (l && !l.startsWith('#'))
    pats.push(new RegExp('^' + l.replace(/^\.?\//, '').replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$'));
  return rel => pats.some(re => re.test(rel.split(path.sep).join('/')));
}
function walk(p, files) {
  const st = fs.statSync(p);
  if (st.isDirectory()) {
    for (const e of fs.readdirSync(p)) if (!['.git', 'node_modules', 'dist', '.venv'].includes(e)) walk(path.join(p, e), files);
  } else if (st.size < 5_000_000) files.push(p);
}

function scan() {
  const min = SEVERITY[opt('--min') || 'high'] ?? 2;
  const targets = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--min');
  const files = [];
  const inputs = [];
  if (targets.length === 0 || targets.includes('-')) inputs.push(['<stdin>', fs.readFileSync(0, 'utf8')]);
  for (const t of targets.filter(t => t !== '-')) {
    const isDir = fs.statSync(t).isDirectory(), base = isDir ? t : '.', ignored = loadIgnore(base), found = [];
    walk(t, found);
    files.push(...found.filter(f => !ignored(path.relative(base, f))));
  }
  for (const f of files) { const buf = fs.readFileSync(f); if (!buf.includes(0)) inputs.push([f, buf.toString('utf8')]); }
  const findings = [];
  for (const [file, text] of inputs) for (const f of scanText(text)) if (SEVERITY[f.severity] >= min) findings.push({ file, ...f });
  if (json) out({ scanned: inputs.length, findings });
  else {
    for (const f of findings) console.log(`${f.severity === 'critical' ? red('CRITICAL') : yellow('HIGH    ')} ${f.file}:${f.line}:${f.col}  ${bold(f.type)}  ${dim(f.preview)}\n         ${f.message}`);
    console.log(findings.length ? red(`\n${findings.length} secret(s) found in ${inputs.length} file(s). Rotate them: move funds to a new wallet.`) : green(`✔ no Zcash secrets found in ${inputs.length} file(s)`));
  }
  process.exitCode = findings.length ? 1 : 0;
}

function conformance() {
  const V = JSON.parse(fs.readFileSync(path.join(here, '../vectors/zip321.json'), 'utf8')).vectors;
  const cmdline = opt('--cmd');
  let check = checkVector;
  if (cmdline) {
    const [exe, ...pre] = cmdline.split(' ').filter(Boolean);
    check = v => {
      const r = spawnSync(exe, [...pre, v.uri], { encoding: 'utf8', timeout: 10000 });
      const accepted = r.status === 0;
      return { pass: accepted === v.valid, got: accepted ? 'accepted' : 'rejected', detail: (r.stderr || r.stdout || '').trim().split('\n')[0].slice(0, 90) };
    };
  }
  const r = runVectors(V, check);
  if (json) return out(r);
  console.log(bold(`ZIP-321 conformance: ${cmdline || 'zeckit'}\n`));
  for (const x of r.results) console.log(`${x.pass ? green('PASS') : red('FAIL')}  ${x.id.padEnd(22)} ${dim(`must ${x.expected}, got ${x.got}`)}${x.pass ? '' : '  ' + yellow(x.why)}`);
  console.log(`\n${r.passed === r.total ? green('✔') : red('✘')} ${r.passed}/${r.total} vectors passed`);
  process.exitCode = r.passed === r.total ? 0 : 1;
}

try {
  if (cmd === 'addr') { const ok = args.filter(a => !a.startsWith('--')).map(printAddr); process.exitCode = ok.every(Boolean) ? 0 : 1; }
  else if (cmd === 'tex') { const a = args[0]; const r = a.toLowerCase().startsWith('tex') ? fromTex(a) : toTex(a); json ? out({ input: a, output: r }) : console.log(r); }
  else if (cmd === 'uri' && args[0] === 'build') {
    const tos = opts('--to'), am = opts('--amount'), me = opts('--memo'), la = opts('--label'), ms = opts('--message');
    const uri = buildURI(tos.map((to, i) => ({ address: to, amount: am[i], memo: me[i], label: la[i], message: ms[i] })));
    json ? out({ uri, lint: lintURI(uri) }) : console.log(uri);
  } else if (cmd === 'uri' && args[0] === 'parse') {
    let r;
    try { r = parseURI(args[1]); } catch (e) { if (json) out({ valid: false, reason: e.message }); else console.log(`${red('✘ invalid ZIP-321 URI:')} ${e.message}`); process.exit(1); }
    const lint = lintURI(args[1]);
    if (json) out({ valid: true, ...r, lint });
    else {
      console.log(green(`✔ valid ZIP-321 URI, ${r.payments.length} payment(s)`));
      for (const p of r.payments) console.log(`  #${p.index} ${p.addressInfo.type}/${p.addressInfo.network} ${p.address.slice(0, 16)}…  ${p.amount != null ? bold(formatAmount(p.amount) + ' ZEC') : dim('no amount')}${p.memo != null ? `  memo: "${p.memo}"` : ''}${p.label ? `  label: "${p.label}"` : ''}${p.message ? `  message: "${p.message}"` : ''}`);
      for (const l of lint) console.log(`  ${yellow('!')} ${l}`);
    }
  } else if (cmd === 'qr') {
    parseURI(args[0]);
    const svg = opt('--svg');
    if (svg) { fs.writeFileSync(svg, qrSvg(args[0])); console.log(`wrote ${svg}`); } else console.log(qrTerminal(args[0]));
  } else if (cmd === 'scan') scan();
  else if (cmd === 'conformance') conformance();
  else { console.log(HELP); process.exitCode = cmd && cmd !== 'help' && cmd !== '--help' ? 2 : 0; }
} catch (e) { console.error(red('error: ') + e.message); process.exitCode = 2; }
