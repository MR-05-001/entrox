import assert from 'node:assert/strict';
import test from 'node:test';
import { command } from './src/commands.ts';

test('command export uses only built-in recipes and shell references (T-39)', () => {
  const hostile = 'file\n`x`$(x)\'\u202e';
  for (const shell of ['powershell', 'posix']) {
    const prefix = shell === 'powershell' ? '$env:' : '$';
    assert.equal(command('fernetDecrypt', shell, hostile),
      `entrox decrypt --envelope fernet --key-file "${prefix}ENTROX_KEY_FILE" -i "${prefix}ENTROX_INPUT" -o "${prefix}ENTROX_OUTPUT"`);
    for (const name of ['ageEncrypt', 'ageDecrypt', 'ageRecipient', 'ageIdentity',
      'ageKeygen', 'fernetEncrypt', 'fernetKeygen', 'entxEncrypt', 'entxDecrypt', 'entxKeygen']) {
      assert.ok(!command(name, shell, hostile).includes(hostile));
    }
    assert.throws(() => command(hostile, shell));
    assert.throws(() => command('__proto__', shell));
  }
  assert.throws(() => command('ageEncrypt', hostile));
});
