import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);

export async function runHomepageVerification(projectId: string, port: number, signal: AbortSignal) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const backend = path.basename(here) === 'dist' ? path.dirname(here) : here;
  const orchestrator = path.resolve(backend, '..', 'orchestrator');
  const python = path.join(orchestrator, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  if (!fs.existsSync(python)) {
    throw Object.assign(new Error('Set up the orchestrator Python environment before running verification.'), { status: 503 });
  }
  try {
    await exec(python, [
      '-B', path.join(orchestrator, 'main.py'), '--verify-browser',
      '--project', projectId, '--service-port', String(port),
    ], {
      cwd: orchestrator,
      env: { ...process.env, NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost' },
      signal, timeout: 210_000, maxBuffer: 128 * 1024, windowsHide: true,
    });
  } catch {
    throw Object.assign(new Error('Browser verification failed. Check Run activity for the recorded result.'), { status: 502 });
  }
}
