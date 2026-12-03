import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

const assets = ['app.css', 'app.js', 'index.html', 'licenses.md'];
const web = dirname(fileURLToPath(import.meta.url));
const scratch = join(web, '..', 'target');
const ui = join(web, '..', 'crates', 'entrox-ui');
const embedded = join(ui, 'assets');
const manifest = join(ui, 'assets.sha256');
const check = process.argv.includes('--check');

await mkdir(scratch, { recursive: true });
const output = await mkdtemp(join(scratch, 'web-bundle-'));
try {
  await build({ root: web, build: { outDir: output, emptyOutDir: false } });
  const generated = (await readdir(output)).sort();
  if (generated.join('\n') !== assets.join('\n')) {
    throw new Error(`Unexpected Vite output. Expected ${assets.join(', ')}. Found ${generated.join(', ')}.`);
  }

  const files = await Promise.all(assets.map(async (name) => {
    const bytes = await readFile(join(output, name));
    const digest = createHash('sha256').update(bytes).digest('hex');
    return { name, bytes, digest };
  }));
  const sha256 = files.map(({ name, digest }) => `${digest}  ${name}\n`).join('');

  if (check) {
    const tracked = (await readdir(embedded)).sort();
    if (tracked.join('\n') !== assets.join('\n') || await readFile(manifest, 'utf8') !== sha256) {
      throw new Error('The embedded UI is stale. Run `npm run build --prefix web`.');
    }
    for (const { name, bytes } of files) {
      if (!(await readFile(join(embedded, name))).equals(bytes)) {
        throw new Error(`${name} is stale. Run \`npm run build --prefix web\`.`);
      }
    }
    console.log('Embedded UI bundle is up to date.');
  } else {
    await mkdir(embedded, { recursive: true });
    await Promise.all(files.map(({ name, bytes }) => writeFile(join(embedded, name), bytes)));
    await writeFile(manifest, sha256);
  }
} finally {
  if (dirname(output) === scratch) {
    await rm(output, { recursive: true, force: true });
  }
}
