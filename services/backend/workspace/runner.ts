// Build/start an application copy with explicit, approved commands and track the process tree we start.
import { spawn, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import path from 'node:path';
import { OutputBuffer, sleep } from '../util.js';
import type { ProjectConfig } from '../config.js';

const ENV_ALLOWLIST = ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'TZ', 'NODE_OPTIONS', 'NVM_DIR', 'SHELL', 'USER'];
const IS_WIN = process.platform === 'win32';
const WIN_ENV = ['SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'APPDATA',
  'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'USERNAME'];

export class StepError extends Error {
  constructor(public readonly step: 'build' | 'start' | 'health', message: string, public readonly output: string) { super(message); }
}

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.unref();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const addr = s.address();
      s.close(() => (typeof addr === 'object' && addr ? resolve(addr.port) : reject(new Error('no port'))));
    });
  });
}

function baseEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [name, value] of Object.entries(process.env)) {
    const key = IS_WIN ? name.toUpperCase() : name;
    if (ENV_ALLOWLIST.includes(key) || (IS_WIN && WIN_ENV.includes(key))) env[key] = value;
  }
  for (const [name, value] of Object.entries(extra)) env[IS_WIN ? name.toUpperCase() : name] = value;
  return { ...env, CI: '1', BROWSER: 'none' };
}

function killGroup(child: ChildProcess) {
  if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) return;
  if (IS_WIN) {
    const taskkill = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe');
    spawn(taskkill, ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' })
      .on('error', () => child.kill());
    return;
  }
  try { process.kill(-child.pid, 'SIGTERM'); } catch { /* already gone */ }
  setTimeout(() => { try { process.kill(-child.pid!, 'SIGKILL'); } catch { /* gone */ } }, 3000).unref();
}

function spawnCommand(cmd: string, cwd: string, env: NodeJS.ProcessEnv) {
  const options = { cwd, env, detached: !IS_WIN, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] as ['ignore', 'pipe', 'pipe'] };
  return IS_WIN
    ? spawn(cmd, [], { ...options, shell: true })
    : spawn('sh', ['-c', cmd], options);
}

function runCommand(cmd: string, cwd: string, env: NodeJS.ProcessEnv, timeoutMs: number, out: OutputBuffer, signal?: AbortSignal): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawnCommand(cmd, cwd, env);
    const timer = setTimeout(() => { out.push(`\n[timed out after ${timeoutMs}ms]\n`); killGroup(child); }, timeoutMs);
    const onAbort = () => { out.push('\n[cancelled]\n'); killGroup(child); };
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort();
    child.stdout!.on('data', (d) => out.push(String(d)));
    child.stderr!.on('data', (d) => out.push(String(d)));
    child.on('error', (e) => { clearTimeout(timer); signal?.removeEventListener('abort', onAbort); reject(e); });
    child.on('exit', (code, sig) => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      resolve(code ?? (sig ? 128 : 1));
    });
  });
}

export interface RunningApp {
  url: string;
  port: number;
  log: () => string;
  stop: () => Promise<void>;
}

export async function buildAndStart(
  workDir: string,
  run: NonNullable<ProjectConfig['run']>,
  onPhase: (phase: 'building' | 'starting' | 'ready') => void,
  signal?: AbortSignal,
): Promise<RunningApp> {
  const out = new OutputBuffer(64 * 1024);
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const healthUrl = new URL(run.healthPath, url);
  if (healthUrl.origin !== url || healthUrl.username || healthUrl.password) {
    throw new StepError('health', 'healthPath must use the application origin', '');
  }
  if (signal?.aborted) throw new StepError('start', 'cancelled', '');
  const env = baseEnv({ ...run.env, [run.portEnv]: String(port) });

  if (run.build) {
    onPhase('building');
    out.push(`$ ${run.build}\n`);
    const code = await runCommand(run.build, workDir, env, run.buildTimeoutMs, out, signal);
    if (signal?.aborted) throw new StepError('build', 'cancelled', out.toString());
    if (code !== 0) throw new StepError('build', `build command exited with code ${code}`, out.toString());
  }

  onPhase('starting');
  out.push(`$ ${run.start}\n`);
  const child = spawnCommand(run.start, workDir, env);
  child.stdout!.on('data', (d) => out.push(String(d)));
  child.stderr!.on('data', (d) => out.push(String(d)));
  let exited: number | null = null;
  let spawnError: Error | undefined;
  child.on('error', (error) => { spawnError = error; });
  child.on('exit', (code) => { exited = code ?? 1; });
  let stopping: Promise<void> | undefined;
  const stop = () => stopping ??= (async () => {
    signal?.removeEventListener('abort', stop);
    killGroup(child);
    for (let i = 0; i < 30 && child.exitCode === null && child.signalCode === null; i++) await sleep(100);
  })();
  signal?.addEventListener('abort', stop, { once: true });

  const deadline = Date.now() + run.startTimeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    if (signal?.aborted) { await stop(); throw new StepError('start', 'cancelled', out.toString()); }
    if (spawnError || exited !== null) {
      signal?.removeEventListener('abort', stop);
      throw new StepError('start', spawnError?.message ?? `start command exited early with code ${exited}`, out.toString());
    }
    try {
      const res = await fetch(healthUrl, { redirect: 'manual', signal: AbortSignal.timeout(2000) });
      await res.body?.cancel();
      if (res.status < 500) { onPhase('ready'); return { url, port, log: () => out.toString(), stop }; }
      lastErr = `health check returned ${res.status}`;
    } catch (e) {
      lastErr = String((e as Error).message ?? e);
    }
    await sleep(250);
  }
  await stop();
  throw new StepError('health', `application not ready within ${run.startTimeoutMs}ms (${lastErr})`, out.toString());
}
