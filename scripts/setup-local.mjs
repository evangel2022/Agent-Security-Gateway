/**
 * Creates a project-local .env with strong random secrets if one does not exist.
 * Never overwrites an existing .env. Does not modify global configuration.
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const envPath = '.env';
if (existsSync(envPath)) {
  console.log('.env already exists — leaving it untouched. Read it locally for the operator credentials.');
  process.exit(0);
}

const password = `Asg-${randomBytes(15).toString('base64url')}`;
const sessionSecret = randomBytes(32).toString('hex');
const pepper = randomBytes(32).toString('hex');
const credentialKey = randomBytes(32).toString('hex');
const mockKey = `mock-${randomBytes(16).toString('hex')}`;
const template = readFileSync('.env.example', 'utf8')
  .replace('replace-with-a-strong-local-admin-password', password)
  .replace('replace-with-64-hex-characters', sessionSecret)
  .replace('replace-with-64-hex-characters', pepper)
  .replace('replace-with-64-hex-characters', credentialKey)
  .replace('local-mock-upstream-key-not-a-real-credential', mockKey);

writeFileSync(envPath, template, { encoding: 'utf8', mode: 0o600 });
mkdirSync('data', { recursive: true });
console.log('Created project-local .env with random secrets (not tracked; readable only by you).');
console.log('Local operator credentials are stored in .env (ASG_ADMIN_USERNAME / ASG_ADMIN_PASSWORD).');
console.log('Next: npm run start (release/package: built artifacts), or npm run build && npm run start from source. Source development: npm run dev.');
