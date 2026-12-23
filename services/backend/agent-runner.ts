import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export interface FindIssuesOptions {
  projectId?: string;
  sessionId?: string;
  runId: string;
  port: number;
  scope: string;
  targetUrl?: string;
  signal: AbortSignal;
}

export function runAgentFindIssues(opts: FindIssuesOptions): Promise<void> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const backend = path.basename(here) === 'dist' ? path.dirname(here) : here;
  const orchestrator = path.resolve(backend, '..', 'orchestrator');
  const python = path.join(orchestrator, '.venv', process.platform === 'win32' ? 'Scripts/python.exe' : 'bin/python');
  if (!fs.existsSync(python)) {
    return Promise.reject(Object.assign(
      new Error('Set up the orchestrator Python environment before running the security agent.'),
      { status: 503 },
    ));
  }

  const args = [
    '-B',
    path.join(orchestrator, 'main.py'),
    '--find-issues',
    '--run-id',
    opts.runId,
    '--service-port',
    String(opts.port),
    '--scope',
    opts.scope,
  ];
  if (opts.projectId) {
    args.push('--project', opts.projectId);
  }
  if (opts.sessionId) {
    args.push('--session-id', opts.sessionId);
  }
  if (opts.targetUrl) {
    args.push('--target-url', opts.targetUrl);
  }

  return new Promise((resolve, reject) => {
    const child = spawn(python, args, {
      cwd: orchestrator,
      env: { ...process.env, NO_PROXY: '127.0.0.1,localhost', no_proxy: '127.0.0.1,localhost' },
      signal: opts.signal,
      windowsHide: true,
    });

    let stderr = '';
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderr.length < 4096) stderr += chunk.toString('utf8');
    });

    child.once('error', (err) => {
      reject(Object.assign(new Error(`Security agent failed to start: ${err.message}`), { status: 502 }));
    });

    child.once('exit', (code, sig) => {
      if (opts.signal.aborted || sig === 'SIGTERM' || sig === 'SIGKILL') {
        reject(Object.assign(new Error('Security agent run was cancelled.'), { status: 499 }));
        return;
      }
      if (code === 0) {
        resolve();
      } else {
        const detail = stderr.trim().split('\n').pop() || `exit code ${code}`;
        reject(Object.assign(new Error(`Security agent exited with error: ${detail}`), { status: 502 }));
      }
    });
  });
}
