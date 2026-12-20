# zeckit — Zcash developer toolkit

**Category:** Developer Tools & Infrastructure · **Zcash Build Weekend Kazakhstan 2026** · MIT

zeckit is a zero-dependency JavaScript library + CLI (+ a browser playground) for people who build Zcash wallets, shops and services:

1. **Address checker** for every Zcash address type: transparent (P2PKH/P2SH), Sapling, Unified (ZIP-316, lists Orchard/Sapling/transparent receivers), **TEX (ZIP-320)** and legacy Sprout. Catches typos by checksum and refuses viewing/spending keys pasted in place of an address.
2. **ZIP-320 converter:** `t1…`/`tm…` P2PKH ⇄ `tex1…`/`textest1…`.
3. **Strict ZIP-321 payment URIs:** build, parse, lint (privacy warnings), terminal/SVG QR codes. Amounts are BigInt zatoshi, never floats.
4. **ZIP-321 conformance suite:** 33 vectors (all examples from ZIP-321 itself + edge cases: leading zeros, 8 decimals, 21M cap, index 1..9999, `req-`, memo on transparent/TEX, 512-byte memo, unicode labels, Unified/TEX recipients). `zeckit conformance --cmd "<any parser>"` tests **any** implementation, in any language, that can be called from a shell.
5. **Secret scanner** for logs, repos and support tickets: Sapling spending keys, Sapling/Unified viewing keys, WIF private keys (`zcashd dumpprivkey`), Sprout spending keys and **BIP-39 seed phrases**. Every hit is checksum-verified (near-zero false positives), the secret is never printed (masked), exit code 1 for CI / pre-commit.

It maps directly onto the category's listed ideas: *payment request compatibility (test ZIP-321 implementations across wallets)*, *secret detection (find sensitive Zcash keys in logs, repositories and support messages)*, *TEX address compatibility* and *privacy diagnostics*.

## Team
- Raim Gaziev (raimgaz), Almaty — solo.

## Zcash integration
| Spec | What zeckit does |
|---|---|
| ZIP-321 | Full parser/builder: paramindex rules, duplicates, `req-` rejection, base64url memos ≤ 512 bytes, memo forbidden on transparent/TEX, percent-encoding only in `qchar`, amount grammar and 21M cap |
| ZIP-316 | Bech32m (no length limit), F4Jumble, padding check, TLV receivers, typecode order/duplicates, MUST-understand metadata; tested on official `zcash-test-vectors` |
| ZIP-320 | TEX encode/decode, tested on the ZIP's own example `t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC ⇄ tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte` |
| Keys | Bech32 HRPs `secret-extended-key-*`, `zxviews`, `zivks`, `uview`, `uivk` (+ testnet), Base58Check WIF (0x80/0xef) and Sprout `SK`/`ST`, BIP-39 checksum |

Real result from this weekend: running the suite against the ZIP-321 parser of our own earlier payments project (ZecBonus) found **2 bugs** in it (it rejected a valid TEX recipient and accepted an empty `zcash:` URI). See the demo video.

## Installation
Node.js 18+. No dependencies, nothing to install.
```bash
git clone https://github.com/raimgaz1/zcash-zeckit && cd zcash-zeckit
node bin/zeckit.mjs help        # or: npm link  ->  zeckit help
```

## Running
```bash
zeckit addr ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez
zeckit tex t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC
zeckit uri build --to <z-addr> --amount 0.25 --memo "Order 42" --label "Coffee" --to <t-addr> --amount 0.01
zeckit uri parse "zcash:…"      # validate + privacy lint
zeckit qr "zcash:…"             # QR in the terminal, or --svg pay.svg
zeckit conformance              # 33/33
zeckit conformance --cmd "node examples/adapter-template.mjs path/to/parser.js parseURI"
zeckit scan examples/leaky-app  # demo folder with dummy keys -> 3 findings, exit code 1
zeckit scan .                   # this repo -> clean
npm start                       # browser playground on http://localhost:8080 (all local, no network)
```
Library:
```js
import { checkAddress, buildURI, parseURI, lintURI, scanText, toTex } from './src/index.js';
```
CI and git hooks: `examples/github-action.yml`, `examples/pre-commit`.
Test fixtures with public test keys go into `.zeckitignore`; single lines can be marked `zeckit:allow`.

## Testing
```bash
npm test        # 24 tests: official ZIP-316 vectors, ZIP-320 example, ZIP-321 examples, BIP-39 vectors, CLI
npm run scan    # the repo scans itself clean
npm run conformance
```

## Limitations
- Format-level validation only: zeckit does not check that a Sapling/Orchard receiver is a valid curve point, and it does not talk to the network or a node.
- The scanner knows the formats listed above; it does not detect raw hex seeds or keys in proprietary wallet files, and an encrypted backup is (correctly) invisible to it.
- `conformance --cmd` treats exit code 0 as "accepted"; field-level checks (amount/memo values) run only for the built-in parser and JS adapters.
- The conformance vectors are our reading of ZIP-321; ZIP-321 examples are copied from the spec, the rest are labelled `source: "ZIP-321 rules"` or `zeckit`.
- Testnet addresses in all examples; dummy keys in `examples/leaky-app` are generated from fixed bytes and hold no funds. No real keys anywhere in the repo or video.

## What was built before / during the event, and what was reused
Everything was written on **Dec 20, 2026** during the hackathon. Reused from my other projects of the same weekend (same author, MIT): the ZIP-316 decoder `src/ua.js` (from ZecPass), SHA-256/ZIP-321 code ideas (from ZecBonus), `vendor/qrcode.mjs` (qrcode-generator by Kazuhiko Arase, MIT). `test/vectors-zip316.json` is a subset of the official zcash-test-vectors (MIT/Apache-2.0). `src/bip39-english.js` is the BIP-39 English wordlist from bitcoin/bips.

## How AI was used
Most of the code, tests, docs and the demo video were generated with **Claude (Anthropic)** acting as a coding agent, following my request and plan for the category. I reviewed the design and can explain every module (see `docs/cheatsheet-ru.md`, my Russian notes). Spec facts were checked against the ZIP texts and official test vectors, not taken on trust; all results in the video are real program output.

## License
MIT, see `LICENSE`.
