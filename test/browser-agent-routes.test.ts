import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { describe, expect, it, vi } from 'vitest';
import { browserAvailable } from '../services/backend/tools/browser/playwright/scenario.js';
import { BrowserAgentSessions } from '../services/backend/tools/browser/playwright/session.js';
import { serviceConfig } from '../services/backend/config.js';
import { ProjectSession } from '../services/backend/workspace/project.js';
import { Service } from '../services/backend/server.js';

async function listen(server: http.Server) {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

function close(server: http.Server) {
  return new Promise<void>((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

describe('project browser agent routes', () => {
  it('releases a managed target that finishes starting after cancellation', async () => {
    const stop = vi.fn(async () => {});
    const startTarget = (signal: AbortSignal) => new Promise<Awaited<ReturnType<ProjectSession['startManagedTarget']>>>((resolve) => {
      signal.addEventListener('abort', () => resolve({
        url: 'http://127.0.0.1:3060', snapshotId: 'snapshot', contentHash: 'hash', log: () => '', stop,
      }), { once: true });
    });
    const sessions = new BrowserAgentSessions(os.tmpdir(), startTarget, () => []);
    const cancel = new AbortController();
    const started = sessions.start(cancel.signal);
    cancel.abort();
    await expect(started).rejects.toThrow('aborted');
    expect(stop).toHaveBeenCalledOnce();
    await sessions.dispose();
  });

  it.skipIf(!browserAvailable().ok && !process.env.WORKBENCH_TEST_CHROMIUM)('owns its session, serves screenshots, and stops its target on close', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'wb-browser-agent-'));
    let offOriginRequests = 0;
    const offOrigin = http.createServer((_req, res) => { offOriginRequests++; res.end('external'); });
    const offOriginUrl = await listen(offOrigin);
    const target = http.createServer((req, res) => {
      if (req.url === '/outside') {
        res.writeHead(302, { Location: offOriginUrl }).end();
        return;
      }
      res.setHeader('Content-Type', 'text/html');
      res.end('<title>Cart</title><h1>Cart</h1><button>Add item</button>');
    });
    const targetUrl = await listen(target);
    let stops = 0;
    const startTarget = async () => ({
      url: targetUrl, snapshotId: 'snapshot', contentHash: 'hash', log: () => '',
      stop: async () => { stops++; },
    });
    const server = http.createServer();
    const serviceUrl = await listen(server);
    const service = new Service(serviceConfig({ port: Number(new URL(serviceUrl).port), dataDir: directory }));
    server.on('request', service.app());
    const project = (name: string) => {
      const root = path.join(directory, name);
      fs.mkdirSync(root);
      const session = new ProjectSession(root, service.store, directory);
      service.sessions.set(session.id, session);
      vi.spyOn(session, 'runApprovedForTargets').mockReturnValue({ ok: true, reason: null });
      vi.spyOn(session, 'startManagedTarget').mockImplementation(startTarget);
      return session;
    };
    const a = project('project-a');
    const b = project('project-b');
    const post = (project: string, route: string, body: Record<string, unknown> = {}) => fetch(
      `${serviceUrl}/api/projects/${project}/browser-agent/${route}`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
    );
    try {
      expect((await post(a.id, 'start', { url: targetUrl })).status).toBe(400);
      const response = await post(a.id, 'start');
      expect(response.status).toBe(200);
      const { sessionId, observation } = await response.json();
      expect(observation.title).toBe('Cart');
      expect((await post(a.id, 'start')).status).toBe(409);
      expect((await post(b.id, `${sessionId}/action`, { action: 'browser_observe' })).status).toBe(404);
      expect((await post(a.id, `${sessionId}/action`, { action: 'browser_navigate', path: targetUrl })).status).toBe(400);
      expect((await post(a.id, `${sessionId}/action`, { action: 'browser_navigate', path: '/outside' })).ok).toBe(false);
      expect(offOriginRequests).toBe(0);
      const recovered = await post(a.id, `${sessionId}/action`, { action: 'browser_observe' });
      expect(recovered.status).toBe(200);
      expect((await recovered.json()).observation.title).toBe('Cart');
      const shotResponse = await post(a.id, `${sessionId}/action`, { action: 'browser_screenshot' });
      expect(shotResponse.status).toBe(200);
      const { result } = await shotResponse.json();
      expect(result.screenshot).toMatch(new RegExp(`^browser-agent/${sessionId}/[0-9a-f-]+[.]png$`));
      const screenshot = await fetch(`${serviceUrl}/api/projects/${a.id}/artifacts/${result.screenshot}`);
      expect(screenshot.status).toBe(200);
      expect(screenshot.headers.get('content-type')).toBe('image/png');
      expect((await screenshot.arrayBuffer()).byteLength).toBeGreaterThan(0);
      expect((await fetch(`${serviceUrl}/api/projects/${b.id}/artifacts/${result.screenshot}`)).status).toBe(404);
      expect((await post(a.id, `${sessionId}/close`)).status).toBe(200);
      expect(stops).toBe(1);
      expect((await post(a.id, `${sessionId}/action`, { action: 'browser_observe' })).status).toBe(404);
    } finally {
      await Promise.all([a.browserAgent.dispose(), b.browserAgent.dispose()]);
      await Promise.all([close(server), close(target), close(offOrigin)]);
      fs.rmSync(directory, { recursive: true, force: true });
    }
  }, 20_000);
});
