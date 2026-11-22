import { DatabaseSync } from 'node:sqlite';
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';

export type AttemptState = 'planned' | 'ready' | 'submitted' | 'confirmed' | 'unavailable' | 'unknown' | 'failed' | 'blocked';
export type Attempt = { state: AttemptState; proof?: string; eventId?: string; reason?: string };
export class State {
  readonly db: DatabaseSync;
  constructor(path = `${process.env.PAIOS_STATE_DIR ?? '.paios'}/state.sqlite`) {
    if (path !== ':memory:') {
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 }); chmodSync(dirname(path), 0o700);
    }
    this.db = new DatabaseSync(path);
    if (path !== ':memory:') chmodSync(path, 0o600);
    this.db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS locks (name TEXT PRIMARY KEY, pid INTEGER NOT NULL, owner TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS attempts (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, due TEXT NOT NULL, payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending');
      CREATE TABLE IF NOT EXISTS notifications (id TEXT PRIMARY KEY, kind TEXT NOT NULL, body TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, at TEXT NOT NULL, action TEXT NOT NULL, result TEXT NOT NULL);`);
  }
  get<T>(key: string): T | undefined {
    const row = this.db.prepare('SELECT value FROM kv WHERE key=?').get(key) as { value: string } | undefined;
    return row ? JSON.parse(row.value) as T : undefined;
  }
  set(key: string, value: unknown) {
    this.db.prepare('INSERT INTO kv VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, JSON.stringify(value));
  }
  remove(key: string) { this.db.prepare('DELETE FROM kv WHERE key=?').run(key); }
  attempt(key: string): Attempt | undefined {
    const row = this.db.prepare('SELECT value FROM attempts WHERE key=?').get(key) as { value: string } | undefined;
    return row ? JSON.parse(row.value) as Attempt : undefined;
  }
  saveAttempt(key: string, value: Attempt) {
    this.db.prepare('INSERT INTO attempts VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated')
      .run(key, JSON.stringify(value), new Date().toISOString());
    this.audit('booking', value.state);
  }
  audit(action: string, result: string) {
    // Only callers' enumerated decisions belong here, never provider payloads.
    this.db.prepare('INSERT INTO audit VALUES (?,?,?,?)').run(randomUUID(), new Date().toISOString(), action, result);
  }
  async locked<T>(name: string, work: () => Promise<T>): Promise<T> {
    const owner = randomUUID();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const prior = this.db.prepare('SELECT pid FROM locks WHERE name=?').get(name) as { pid: number } | undefined;
      if (prior) {
        let alive = true;
        try { process.kill(prior.pid, 0); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ESRCH') alive = false; }
        if (alive) throw new Error('RUN_LOCKED: another process owns this operation');
        this.db.prepare('DELETE FROM locks WHERE name=?').run(name);
      }
      this.db.prepare('INSERT INTO locks VALUES (?,?,?)').run(name, process.pid, owner);
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    try { return await work(); } finally { this.db.prepare('DELETE FROM locks WHERE name=? AND owner=?').run(name, owner); }
  }
  close() { this.db.close(); }
}
