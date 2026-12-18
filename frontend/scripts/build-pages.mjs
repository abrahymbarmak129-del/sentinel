// Builds the console into one self-contained index.html for GitHub Pages.
//
//   node frontend/scripts/build-pages.mjs [outDir]
//
// GitHub Pages serves the gh-pages branch as static files, and the console is deployed as a
// single file: the JS and CSS are inlined into index.html so there is no asset path to get
// wrong and no stale-chunk mismatch after a deploy.
//
// The inlining uses function replacements, not string replacements: `String.replace` treats
// `$$`, `$&` and friends in the replacement as patterns, and a bundle contains those
// sequences (React's `$$typeof` is the famous one). That mistake shipped a blank page once.

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const frontend = path.resolve(here, '..');
const repo = path.resolve(frontend, '..');
const outDir = path.resolve(process.argv[2] ?? path.join(repo, 'dist-pages'));

execFileSync('npx', ['vite', 'build'], { cwd: frontend, stdio: 'inherit' });

const dist = path.join(frontend, 'dist');
let html = fs.readFileSync(path.join(dist, 'index.html'), 'utf8');

function readAsset(href) {
  const file = path.join(dist, href.replace(/^\//, ''));
  if (!fs.existsSync(file)) throw new Error(`asset referenced by index.html is missing: ${href}`);
  return fs.readFileSync(file, 'utf8');
}

let inlinedJs = 0;
let inlinedCss = 0;

html = html.replace(/<script\b[^>]*\bsrc="([^"]+)"[^>]*><\/script>/g, (tag, src) => {
  if (!src.endsWith('.js')) return tag;
  const code = readAsset(src);
  inlinedJs += code.length;
  // Function replacement: the code is data, never a replacement pattern.
  return `<script type="module">${code}</script>`;
});

html = html.replace(/<link\b[^>]*\brel="stylesheet"[^>]*>/g, (tag) => {
  const m = tag.match(/href="([^"]+)"/);
  if (!m) return tag;
  const css = readAsset(m[1]);
  inlinedCss += css.length;
  return `<style>${css}</style>`;
});

// The icon points at a Vite placeholder that Pages does not serve; drop it rather than 404.
html = html.replace(/<link\b[^>]*\brel="icon"[^>]*>\s*/g, '');

if (/<script\b[^>]*\bsrc=|<link\b[^>]*\brel="stylesheet"/.test(html)) {
  throw new Error('index.html still references an external asset after inlining');
}

fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, 'index.html');
fs.writeFileSync(outFile, html);

const openapi = path.join(frontend, 'public', 'openapi.json');
if (fs.existsSync(openapi)) fs.copyFileSync(openapi, path.join(outDir, 'openapi.json'));

const bytes = fs.statSync(outFile).size;
console.log(`wrote ${outFile} (${bytes} bytes; js ${inlinedJs}, css ${inlinedCss})`);
