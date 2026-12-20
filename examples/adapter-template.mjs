// Adapter template for `zeckit conformance --cmd`.
// Wrap ANY ZIP-321 parser: exit 0 if it accepts the URI (last CLI argument), exit 1 if it rejects.
// Usage: zeckit conformance --cmd "node examples/adapter-template.mjs path/to/your-parser.js parseURI"
import { pathToFileURL } from 'node:url';
import path from 'node:path';
const [modPath, fnName = 'parseURI', uri] = process.argv.slice(2);
const mod = await import(pathToFileURL(path.resolve(modPath)).href);
try { mod[fnName](uri); process.exit(0); } catch (e) { console.error(e.message); process.exit(1); }
