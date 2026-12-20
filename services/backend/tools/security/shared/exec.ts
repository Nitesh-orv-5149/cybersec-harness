// Safe subprocess execution for scanners: argument arrays (no shell), a minimal environment, a hard
// timeout that kills the whole process group, bounded stdout/stderr, and cancellation.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { OutputBuffer, redact } from '../../../util.js';
import type { Exec, ExecResult, Which } from './types.js';

const IS_WIN = process.platform === 'win32';
const ENV_KEYS = ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TMPDIR', 'TZ', 'USER', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME'];
// Windows programs need these to start at all (SystemRoot for networking, PATHEXT/COMSPEC for .cmd shims, profile dirs for caches).
const WIN_ENV_KEYS = ['SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'PROGRAMDATA', 'PROGRAMFILES', 'USERNAME'];
// Network/registry configuration the tools need to honour the user's own proxy and registry settings.
const ENV_PATTERNS = [/^npm_config_/i, /^https?_proxy$/i, /^no_proxy$/i, /^SSL_CERT_(FILE|DIR)$/, /^NODE_EXTRA_CA_CERTS$/, /^TRIVY_/, /^OSV_/];

export function scannerEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    // Windows env names are case-insensitive (PATH is usually spelled "Path").
    const key = IS_WIN ? k.toUpperCase() : k;
    if (ENV_KEYS.includes(key) || (IS_WIN && WIN_ENV_KEYS.includes(key)) || ENV_PATTERNS.some((re) => re.test(k))) env[k] = v;
  }
  return { ...env, NO_COLOR: '1', CI: '1' };
}

/** Windows resolves commands by PATHEXT; only files with one of those extensions are runnable. */
const winExts = () => (process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean).map((e) => e.toLowerCase());
const isBatch = (p: string) => IS_WIN && /\.(cmd|bat)$/i.test(p);

/**
 * Node refuses to spawn .cmd/.bat without a shell, so run them through cmd.exe with every argument quoted.
 * cmd.exe still expands %VAR% and cannot escape a double quote inside quotes, so those are refused rather than mangled.
 */
function batchCommandLine(binary: string, args: string[]): string {
  const bad = [binary, ...args].find((a) => /["%\r\n]/.test(a));
  if (bad !== undefined) throw new Error(`refusing to pass an argument containing ", % or a newline to ${path.basename(binary)} through cmd.exe`);
  return [binary, ...args].map((a) => `"${a}"`).join(' ');
}

/** For tools that only talk to a local target: no proxy settings, and an explicit no-proxy for everything. */
export function localOnlyEnv(): NodeJS.ProcessEnv {
  const env = scannerEnv();
  for (const k of Object.keys(env)) if (/^(https?|all)_proxy$/i.test(k) || /^no_proxy$/i.test(k)) delete env[k];
  return { ...env, NO_PROXY: '*', no_proxy: '*' };
}

export const which: Which = (name, explicit) => {
  // On Windows X_OK only checks existence, so a file is runnable only if its extension is in PATHEXT.
  const isExec = (p: string) => {
    try {
      fs.accessSync(p, fs.constants.X_OK);
      return fs.statSync(p).isFile() && (!IS_WIN || winExts().includes(path.extname(p).toLowerCase()));
    } catch { return false; }
  };
  if (explicit) return path.isAbsolute(explicit) && isExec(explicit) ? explicit : null;
  // `npm` on Windows has an extension-less sh script next to npm.cmd; try the PATHEXT variants, not the bare name.
  const candidates = IS_WIN && !path.extname(name) ? winExts().map((e) => name + e) : [name];
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    for (const c of candidates) {
      const p = path.join(dir, c);
      if (isExec(p)) return p;
    }
  }
  return null;
};

export const execTool: Exec = (binary, args, opts) => new Promise<ExecResult>((resolve) => {
  if (opts.signal?.aborted) {
    resolve({ exitCode: null, signal: null, stdout: '', stdoutBytes: 0, stdoutTruncated: false, stderrTail: '', timedOut: false, cancelled: true, spawnError: null, durationMs: 0 });
    return;
  }
  const started = Date.now();
  const chunks: Buffer[] = [];
  let bytes = 0;
  let truncated = false;
  let timedOut = false;
  let cancelled = false;
  const tail = opts.stderrTailBytes ?? 4000;
  const stderr = new OutputBuffer(Math.max(8 * 1024, tail * 2));
  let child;
  try {
    const env = { ...(opts.localOnly ? localOnlyEnv() : scannerEnv()), ...(opts.extraEnv ?? {}) };
    // detached gives a POSIX process group to kill; on Windows it would open a console window instead, and taskkill /T kills the tree.
    const common = { cwd: opts.cwd, env, detached: !IS_WIN, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] as ['ignore', 'pipe', 'pipe'] };
    child = isBatch(binary)
      ? spawn(batchCommandLine(binary, args), { ...common, shell: true })
      : spawn(binary, args, { ...common, shell: false });
  } catch (e) {
    resolve({ exitCode: null, signal: null, stdout: '', stdoutBytes: 0, stdoutTruncated: false, stderrTail: '', timedOut: false, cancelled: false, spawnError: String((e as Error).message ?? e), durationMs: 0 });
    return;
  }
  const kill = () => {
    if (child.pid === undefined || child.exitCode !== null) return;
    if (IS_WIN) {
      // No process groups on Windows: kill the whole tree (cmd.exe shim plus the real tool).
      const killChild = () => {
        if (child.exitCode === null && child.signalCode === null) child.kill();
      };
      const taskkill = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe');
      const killer = spawn(taskkill, ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      killer.on('error', killChild);
      killer.on('exit', (code) => { if (code !== 0) killChild(); });
      return;
    }
    try { process.kill(-child.pid, 'SIGTERM'); } catch { /* gone */ }
    setTimeout(() => { try { process.kill(-child.pid!, 'SIGKILL'); } catch { /* gone */ } }, 2000).unref();
  };
  const timer = setTimeout(() => { timedOut = true; kill(); }, opts.timeoutMs);
  const onAbort = () => { cancelled = true; kill(); };
  opts.signal?.addEventListener('abort', onAbort, { once: true });
  if (opts.signal?.aborted) onAbort();
  let spawnError: string | null = null;
  let settled = false;
  const finish = (code: number | null, sig: string | null) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    opts.signal?.removeEventListener('abort', onAbort);
    resolve({
      exitCode: code, signal: sig, stdout: Buffer.concat(chunks).toString('utf8'), stdoutBytes: bytes, stdoutTruncated: truncated,
      stderrTail: redact(stderr.toString()).slice(-tail), timedOut, cancelled, spawnError, durationMs: Date.now() - started,
    });
  };
  child.on('error', (e) => { spawnError = e.message; setTimeout(() => finish(null, null), 50); });
  child.stdout!.on('data', (d: Buffer) => {
    if (opts.discardStdout) { bytes += d.length; opts.onStdout?.(d.toString('utf8')); return; }
    if (truncated) return;
    if (bytes + d.length > opts.maxOutputBytes) { truncated = true; kill(); return; }
    chunks.push(d);
    bytes += d.length;
    opts.onStdout?.(d.toString('utf8'));
  });
  child.stderr!.on('data', (d: Buffer) => { const t = d.toString('utf8'); stderr.push(t); opts.onStderr?.(t); });
  child.on('close', (code, sig) => finish(code, sig));
});
