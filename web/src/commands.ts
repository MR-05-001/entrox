const recipes = {
  ageEncrypt: ['encrypt', '--envelope', 'age', '--prompt-key', '-i', 'INPUT', '-o', 'OUTPUT'],
  ageDecrypt: ['decrypt', '--envelope', 'age', '--prompt-key', '-i', 'INPUT', '-o', 'OUTPUT'],
  ageRecipient: ['encrypt', '--envelope', 'age', '--pubkey', 'RECIPIENT', '-i', 'INPUT', '-o', 'OUTPUT'],
  ageIdentity: ['decrypt', '--envelope', 'age', '--key-file', 'KEY_FILE', '-i', 'INPUT', '-o', 'OUTPUT'],
  ageKeygen: ['keygen', '-a', 'age', '-o', 'KEY_FILE'],
  fernetEncrypt: ['encrypt', '--envelope', 'fernet', '--key-file', 'KEY_FILE', '-i', 'INPUT', '-o', 'OUTPUT'],
  fernetDecrypt: ['decrypt', '--envelope', 'fernet', '--key-file', 'KEY_FILE', '-i', 'INPUT', '-o', 'OUTPUT'],
  fernetKeygen: ['keygen', '-a', 'fernet', '-o', 'KEY_FILE'],
  entxEncrypt: ['encrypt', '--envelope', 'entx', '--kdf', 'raw', '--key-file', 'KEY_FILE', '-i', 'INPUT', '-o', 'OUTPUT'],
  entxDecrypt: ['decrypt', '--envelope', 'entx', '--key-file', 'KEY_FILE', '-i', 'INPUT', '-o', 'OUTPUT'],
  entxKeygen: ['keygen', '-a', 'raw', '-o', 'KEY_FILE'],
} as const;

export type Recipe = keyof typeof recipes;
export type Shell = 'posix' | 'powershell';

export function command(recipe: Recipe, shell: Shell): string {
  if (!Object.hasOwn(recipes, recipe) || (shell !== 'posix' && shell !== 'powershell')) {
    throw new Error('Unknown command template');
  }
  const prefix = shell === 'posix' ? '$ENTROX_' : '$env:ENTROX_';
  const tokens = recipes[recipe].map(token =>
    /^[A-Z_]+$/.test(token) ? '"' + prefix + token + '"' : token,
  );
  return ['entrox', ...tokens].join(' ');
}
