import assert from 'node:assert/strict';
import test from 'node:test';
import { bytesFromResult, describeBytes, frameRun, INPUT_LIMIT, prettyReport, visibleText } from './src/workbench.ts';

test('D9 frames UTF-8 metadata followed by the original bytes at the input limit', async () => {
  const options = { operation: 'transform', algorithm: 'repeating-xor', direction: 'decode', parameter: 'key=été' };
  const bytes = new Uint8Array(INPUT_LIMIT);
  bytes.set([0x7b, 0x00, 0xff]);
  bytes[bytes.length - 1] = 0x80;
  const body = frameRun(options, new Blob([bytes]));
  assert.equal(body.type, 'application/octet-stream');
  const wire = await body.arrayBuffer();
  const headerBytes = new DataView(wire).getUint32(0);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(wire.slice(4, 4 + headerBytes))), options);
  assert.deepEqual(new Uint8Array(wire, 4 + headerBytes), bytes);
  assert.throws(() => frameRun(options, new Blob([bytes, 'x'])), /8 MiB/);
  assert.throws(() => frameRun({ ...options, parameter: 'é'.repeat(8192) }, new Blob()), /settings/);
});

test('displays controls visibly and exposes only verified payload bytes', () => {
  const injected = 'data\u001b]52;\u0007\u0085\u202ename';
  assert.equal(visibleText(injected), 'data\\u001b]52;\\u0007\\u0085\\u202ename');
  assert.ok(prettyReport({ injected }).includes('\\u202e'));
  const value = { status: 'solved', result_base64: 'AP+A' };
  assert.equal(bytesFromResult(value), undefined);
  const bytes = bytesFromResult({ ...value, verified: true });
  assert.deepEqual(bytes, new Uint8Array([0, 255, 128]));
  assert.equal(describeBytes(bytes).preview, '00 ff 80');
  assert.equal(describeBytes(new TextEncoder().encode(injected)).preview, visibleText(injected));
});
