import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';

export interface Vault { get<T>(key: string): Promise<T | undefined>; set(key: string, value: unknown): Promise<void>; delete(key: string): Promise<void> }
const run = promisify(execFile);
const service = 'uk.paios.local.v1';
export class KeychainVault implements Vault {
  private validate(key: string) {
    if (process.platform !== 'darwin') throw new Error('SECURE_STORE_REQUIRED: macOS Keychain is required; no plaintext fallback');
    if (!/^[a-z0-9-]+$/.test(key)) throw new Error('INVALID_SECRET_KEY');
  }
  async get<T>(key: string): Promise<T | undefined> {
    this.validate(key);
    try {
      const { stdout } = await run('/usr/bin/security', ['find-generic-password', '-s', service, '-a', key, '-w']);
      return JSON.parse(Buffer.from(stdout.trim(), 'base64').toString('utf8')) as T;
    } catch (e) {
      if ((e as { code?: number }).code === 44) return undefined;
      throw new Error('KEYCHAIN_READ_FAILED: access may require local consent');
    }
  }
  async set(key: string, value: unknown) {
    this.validate(key);
    // Secret enters security via stdin, never process arguments or terminal output.
    const encoded = Buffer.from(JSON.stringify(value)).toString('base64');
    await new Promise<void>((resolve, reject) => {
      const child = spawn('/usr/bin/security', ['-i'], { stdio: ['pipe', 'ignore', 'pipe'] });
      let diagnostic = '';
      child.stderr.on('data', (chunk: Buffer) => { diagnostic += chunk.toString(); });
      child.on('error', () => reject(new Error('KEYCHAIN_WRITE_FAILED')));
      child.on('close', code => {
        // security interactive mode may return zero even for a failed command.
        if (code !== 0 || /SecKeychain|error:|failed|denied/i.test(diagnostic)) reject(new Error('KEYCHAIN_WRITE_FAILED'));
        else resolve();
      });
      child.stdin.end(`add-generic-password -U -s ${service} -a ${key} -w ${encoded}\n`);
    });
    const check = await this.get(key);
    if (JSON.stringify(check) !== JSON.stringify(value)) throw new Error('KEYCHAIN_WRITE_VERIFICATION_FAILED');
  }
  async delete(key: string) {
    this.validate(key);
    try { await run('/usr/bin/security', ['delete-generic-password', '-s', service, '-a', key]); }
    catch (e) { if ((e as { code?: number }).code !== 44) throw new Error('KEYCHAIN_DELETE_FAILED'); }
  }
}
