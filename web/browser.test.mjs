import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { resolve } from 'node:path';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { chromium } from 'playwright-core';

async function launch(t) {
  const program = process.env.ENTROX_UI_BIN ?? resolve('../target/debug', process.platform === 'win32' ? 'entrox-ui.exe' : 'entrox-ui');
  const server = spawn(program, ['--no-open'], { stdio: ['ignore', 'pipe', 'inherit'], windowsHide: true });
  t.after(() => { server.kill(); });
  const lines = createInterface({ input: server.stdout });
  t.after(() => lines.close());
  const [link] = await Promise.race([
    once(lines, 'line'),
    once(server, 'exit').then(() => { throw new Error('Workbench exited before launch'); }),
  ]);
  const origin = new URL(link).origin;
  const browser = await chromium.launch({ executablePath: process.env.CHROME_BIN });
  t.after(() => browser.close());
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.name));
  await page.addInitScript(() => {
    window.policyViolations = [];
    document.addEventListener('securitypolicyviolation', e => window.policyViolations.push(e.violatedDirective));
  });
  return { page, link, origin, errors };
}

test('packaged page exchanges the nonce, reloads, exports a command and signs out', { timeout: 45000 }, async t => {
  const { page, link, origin, errors } = await launch(t);
  await page.goto(link);
  await page.getByRole('heading', { name: 'Connected to Entrox' }).waitFor();
  assert.equal(page.url(), origin + '/');
  await page.reload();
  await page.getByRole('heading', { name: 'Connected to Entrox' }).waitFor();
  const cookies = await page.context().cookies();
  assert.equal(cookies.length, 1);
  assert.ok(cookies[0].httpOnly && cookies[0].sameSite === 'Strict');
  const commands = page.getByText('Encryption and key generation', { exact: true });
  await page.getByLabel('Operation', { exact: true }).waitFor({ state: 'attached' });
  await page.getByText('Loading operations…', { exact: true }).waitFor({ state: 'hidden' });
  if (!(await page.getByLabel('Operation', { exact: true }).isVisible())) await commands.click();
  await page.getByLabel('Operation', { exact: true }).selectOption('fernetDecrypt');
  await page.getByLabel('Shell', { exact: true }).selectOption('powershell');
  const cmd = await page.getByRole('textbox', { name: 'CLI command', exact: true }).inputValue();
  assert.ok(cmd.includes('--key-file "$env:ENTROX_KEY_FILE"'));
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('heading', { name: 'Connect to Entrox', exact: true }).waitFor();
  assert.equal(await page.evaluate(async () => (await fetch('/api/session')).status), 401);
  assert.deepEqual(await page.evaluate(() => window.policyViolations), []);
  assert.deepEqual(errors, []);
});

const cli = process.env.ENTROX_CLI_BIN ?? resolve('../target/debug', process.platform === 'win32' ? 'entrox.exe' : 'entrox');

async function run(page, action) {
  const pending = page.waitForResponse(r => new URL(r.url()).pathname === '/api/run');
  await page.getByRole('button', { name: action, exact: true }).click();
  return (await pending).json();
}

test('T-40 packaged Auto Decode downloads the CLI fixture byte for byte', { timeout: 45000 }, async t => {
  const { page, link, errors } = await launch(t);
  const png = await readFile(new URL('../fuzz/seeds/inspect_parse/pixel.png', import.meta.url));
  const encode = (algorithm, input) => execFileSync(cli, ['encode', '-a', algorithm], { input });
  const layered = encode('base64', encode('hex', png));
  const reference = execFileSync(cli, ['auto', '-j', '1'], { input: layered });
  assert.deepEqual(reference, png);

  await page.goto(link);
  await page.getByRole('button', { name: 'Auto Decode', exact: true }).click();
  await page.getByRole('button', { name: 'File', exact: true }).click();
  await page.getByLabel('Upload a file').setInputFiles({
    name: 'sample.bin', mimeType: 'application/octet-stream', buffer: layered,
  });
  await page.getByText('Check an expected output digest', { exact: true }).click();
  await page.getByLabel('Expected output digest', { exact: true }).fill(createHash('sha256').update(png).digest('hex'));
  const solved = await run(page, 'Find decoding chains');
  assert.equal(solved.status, 'solved');
  assert.equal(solved.verified, true);
  assert.equal(solved.report.digest_matches, true);
  assert.deepEqual(solved.report.results[0].chain.map(step => step.op), ['base64', 'hex']);
  await page.getByText(/% confidence/).first().waitFor();
  const downloading = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download result' }).click();
  const saved = await downloading;
  assert.equal(saved.suggestedFilename(), 'entrox-output.bin');
  assert.deepEqual(await readFile(await saved.path()), reference);

  await page.getByLabel('Expected output digest', { exact: true }).fill('0'.repeat(64));
  const mismatch = await run(page, 'Find decoding chains');
  assert.equal(mismatch.status, 'mismatch');
  assert.equal(mismatch.report.digest_matches, false);
  assert.equal(mismatch.result_base64, undefined);
  await page.getByText('Digest mismatch', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Download result' }).count(), 0);
  assert.deepEqual(await page.evaluate(() => window.policyViolations), []);
  assert.deepEqual(errors, []);
});

test('T-40 reports malformed input, inconclusive detection and digest mismatch', { timeout: 45000 }, async t => {
  const { page, link, errors } = await launch(t);
  await page.goto(link);
  await page.getByRole('button', { name: 'Transform', exact: true }).click();
  await page.getByLabel('Input text').fill('YQ==!');
  const malformed = await run(page, 'Run transform');
  assert.equal(malformed.status, 'invalid_data');
  assert.equal(malformed.result_base64, undefined);
  await page.getByText('Malformed or incomplete input').waitFor();

  await page.getByRole('button', { name: 'Auto Decode', exact: true }).click();
  await page.getByLabel('Input text').fill('SGVsbG8h');
  const inconclusive = await run(page, 'Find decoding chains');
  assert.ok(['ambiguous', 'no_solution'].includes(inconclusive.status));
  assert.equal(inconclusive.result_base64, undefined);
  assert.equal(await page.getByRole('button', { name: 'Download result' }).count(), 0);

  await page.getByRole('button', { name: 'Verify', exact: true }).click();
  await page.getByLabel('Expected digest', { exact: true }).fill('0'.repeat(64));
  assert.equal((await run(page, 'Verify digest')).status, 'mismatch');
  await page.getByText('Digest mismatch', { exact: true }).waitFor();
  assert.deepEqual(errors, []);
});
