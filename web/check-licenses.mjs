import { readFile } from 'node:fs/promises';

const lock = JSON.parse(await readFile(new URL('./package-lock.json', import.meta.url), 'utf8'));
const allowed = new Set(['MIT', 'Apache-2.0', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause']);
for (const [path, pkg] of Object.entries(lock.packages)) {
  if (path === '' || allowed.has(pkg.license)) continue;
  // Lightning CSS and its platform binaries are build tools. Vite ships separate
  // license notices for the runtime code actually embedded in the UI.
  if (pkg.dev && pkg.license === 'MPL-2.0' && /^node_modules\/lightningcss(?:-[a-z0-9-]+)?$/.test(path)) continue;
  throw new Error(`Review the license of ${path}: ${pkg.license ?? 'missing'}`);
}
