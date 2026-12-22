import { execFile } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import express from 'express';
import { PNG } from 'pngjs';
import { describe, expect, it, vi } from 'vitest';
import { loadProjectConfig, serviceConfig } from '../services/backend/config.js';
import { ProjectSession } from '../services/backend/workspace/project.js';
import { Service } from '../services/backend/server.js';
import { MemoryStore } from './helpers/memoryStore.js';

const exec = promisify(execFile);
const repo = fileURLToPath(new URL('../', import.meta.url));
const python = process.env.WORKBENCH_TEST_PYTHON;
const sampleApp = process.env.WORKBENCH_TEST_SAMPLE_APP;
const baselineActions = ['start', 'browser_wait', 'browser_network', 'browser_console', 'browser_screenshot'];
const home = 'home-load';
const empty = 'empty-order-rejected';
const homeChecks = { home_visible: true, home_http_success: true, passive_load_only: true };
const emptyChecks = { empty_form_identified: true, rejection_visible: true, order_http_400: true };

interface Activity {
  tool: string;
  data: {
    runId: string;
    stage: string;
    status: string;
    requirement: string | null;
    from: string;
    to: string;
    checks?: unknown;
    screenshot?: string;
    network?: { method: string; path: string; type: string; status: number | null }[];
    console?: { level: string }[];
  };
}

function sequence(events: Activity[]) {
  return events.map(({ data }) => [data.stage, data.status, data.requirement, data.from, data.to]);
}

function exchange(stage: string, status: string, requirement: string | null) {
  const participants = ['orchestrator', 'browser_agent'];
  return [stage, status, requirement, ...(stage === 'result' ? participants.reverse() : participants)];
}

// Set WORKBENCH_TEST_PYTHON to an interpreter with services/orchestrator/requirements.txt installed.
// The sample-app needs its installed dependencies and Playwright Chromium or Chrome.
describe.skipIf(!python || !sampleApp)('standalone Python browser verification through the real service', () => {
  it('runs the baseline, gates the additional check and records browser evidence', async () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wbv-'));
    const server = http.createServer();
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const serviceUrl = `http://127.0.0.1:${port}`;
    const service = new Service(serviceConfig({ port, dataDir }));
    const store = new MemoryStore();
    Object.assign(service.store, { available: true, col: store.col.bind(store) });
    const root = path.resolve(sampleApp!);
    const project = new ProjectSession(root, service.store, dataDir);
    service.sessions.set(project.id, project);
    const projectUrl = `${serviceUrl}/api/projects/${project.id}`;
    const startTarget = project.startManagedTarget.bind(project);
    const running: { url: string; stop: () => Promise<void> }[] = [];
    vi.spyOn(project, 'startManagedTarget').mockImplementation(async (signal) => {
      const target = await startTarget(signal);
      const stop = vi.fn(target.stop);
      running.push({ url: target.url, stop });
      return { ...target, stop };
    });

    const exchanges: { route: string; body: Record<string, unknown> }[] = [];
    const app = express();
    app.use(express.json(), (req, _res, next) => {
      if (req.method === 'POST' && req.path.startsWith(`/api/projects/${project.id}/browser-agent/`)) {
        exchanges.push({ route: req.path.split('/').at(-1)!, body: req.body });
      }
      next();
    });
    app.use(service.app());
    server.on('request', app);

    const options = {
      cwd: repo,
      timeout: 45_000,
      env: { ...process.env, NO_PROXY: '127.0.0.1,localhost' },
    };
    const readEvents = async (): Promise<Activity[]> => {
      const response = await fetch(`${projectUrl}/agent/events`);
      expect(response.status).toBe(200);
      return ((await response.json()) as Activity[]).filter((event) => event.tool === 'browser_verify');
    };
    const checkScreenshot = async (artifact: string) => {
      expect(artifact).toMatch(/^browser-agent\/[\w-]+\/[\w-]+\.png$/);
      const response = await fetch(`${projectUrl}/artifacts/${artifact}`);
      expect(response.status).toBe(200);
      expect(response.headers.get('content-type')).toBe('image/png');
      expect(PNG.sync.read(Buffer.from(await response.arrayBuffer())).width).toBeGreaterThan(0);
    };

    try {
      await project.init();
      const inspectChanges = () => exec(python!, [
        '-B', 'services/orchestrator/main.py', '--inspect-api-changes', '--project', project.id,
        '--service-port', String(port),
      ], options);
      expect(JSON.parse((await inspectChanges()).stdout).affectedEndpoints).toEqual([]);
      const source = fs.readFileSync(path.join(root, 'src', 'server.js'), 'utf8');
      const previousVersion = project.live!.graphVersion;
      expect(await project.setBuffer('src/server.js',
        source + "\napp.get('/test-api-change', (_req, res) => res.send('ok'));\n")).toEqual({ accepted: true });
      await vi.waitFor(() => expect(project.live!.graphVersion).toBeGreaterThan(previousVersion), 5000);
      const inspected = await inspectChanges();
      expect(JSON.parse(inspected.stdout)).toMatchObject({
        affectedEndpoints: expect.arrayContaining([{ method: 'GET', path: '/test-api-change' }]),
        removedEndpointIds: [],
      });
      expect(exchanges).toEqual([]);
      expect(running).toEqual([]);
      const runHomepage = (body: object) => fetch(`${projectUrl}/agent/verify-homepage`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
      });
      expect((await runHomepage({})).status).toBe(409);
      expect(running).toEqual([]);
      await project.approveRunConfig(loadProjectConfig(root).runHash!);
      expect((await runHomepage({ prompt: 'Open the homepage' })).status).toBe(400);
      const denied = await runHomepage({});
      expect(denied.status).toBe(200);
      expect(await denied.json()).toEqual({ status: 'completed' });
      const deniedExchanges = exchanges.splice(0);
      expect(deniedExchanges.map(({ route, body }) => body.action ?? route)).toEqual([...baselineActions, 'close']);
      const deniedEvents = await readEvents();
      const commonEvents = [exchange('start', 'run', null), exchange('handoff', 'run', home), exchange('result', 'ok', home)];
      expect(sequence(deniedEvents)).toEqual([
        ...commonEvents, exchange('approval', 'skipped', empty), exchange('result', 'completed', null),
      ]);
      expect(deniedEvents[2].data.checks).toEqual(homeChecks);
      expect(deniedEvents[2].data.network).toContainEqual({ method: 'GET', path: '/', type: 'document', status: 200 });
      expect(deniedEvents[2].data.network?.every(({ method }) => ['GET', 'HEAD', 'OPTIONS'].includes(method))).toBe(true);
      await checkScreenshot(deniedEvents[2].data.screenshot!);
      const deniedRunId = deniedEvents[0].data.runId;
      expect(store.col('agent_runs').docs).toEqual([expect.objectContaining({ _id: deniedRunId, status: 'completed', toolCallCount: 1 })]);
      expect(store.col('agent_events').docs).toEqual([
        expect.objectContaining({ runId: deniedRunId, type: 'tool_call', status: 'ok', input: { requirement: home, checks: homeChecks } }),
        expect.objectContaining({ runId: deniedRunId, type: 'decision', status: 'skipped' }),
      ]);
      expect(store.col('agent_memories').docs).toEqual([expect.objectContaining({
        subject: { type: 'project', key: `browser-requirement:${home}` },
        status: 'active',
        content: '[clean] home_visible=pass, home_http_success=pass, passive_load_only=pass',
        createdByRun: deniedRunId,
      })]);

      // Emulate a human accepting the fixed follow-up without adding an approval bypass to the CLI.
      const accept = [
        'import sys',
        'sys.path.insert(0, "services/orchestrator")',
        'import browser_verify, harness',
        'harness.HARNESS_HTTP = sys.argv[1]',
        'def approve():',
        '    print("Approved in integration test")',
        '    return True',
        'raise SystemExit(0 if browser_verify.run(sys.argv[2], approve=approve) else 1)',
      ].join('\n');
      const approved = await exec(python!, ['-B', '-c', accept, serviceUrl, project.id], options);
      expect(approved.stdout).toContain('Approved in integration test');
      expect(approved.stdout).toContain('Baseline and approved empty-order check verified');
      const approvedEvents = (await readEvents()).slice(deniedEvents.length);
      expect(sequence(approvedEvents)).toEqual([
        ...commonEvents, exchange('approval', 'ok', empty), exchange('handoff', 'run', empty),
        exchange('result', 'ok', empty), exchange('result', 'completed', null),
      ]);
      expect(exchanges.map(({ route, body }) => body.action ?? route)).toEqual([
        ...baselineActions, 'browser_navigate', 'browser_network', 'browser_click', 'browser_wait',
        'browser_network', 'browser_console', 'browser_screenshot', 'close',
      ]);
      expect(exchanges[5].body).toEqual({ action: 'browser_navigate', path: '/orders.html' });
      expect(exchanges[7].body).toEqual({ action: 'browser_click', element: expect.stringMatching(/^e\d+$/), revision: expect.any(Number) });
      const result = approvedEvents[5].data;
      expect(result.checks).toEqual(emptyChecks);
      expect(result.network?.filter(({ method }) => !['GET', 'HEAD', 'OPTIONS'].includes(method))).toEqual([
        { method: 'POST', path: '/api/orders', type: 'fetch', status: 400 },
      ]);
      expect(result.console?.every((row) => Object.keys(row).join() === 'level')).toBe(true);
      await checkScreenshot(approvedEvents[2].data.screenshot!);
      await checkScreenshot(result.screenshot!);
      const approvedRunId = approvedEvents[0].data.runId;
      expect(store.col('agent_runs').docs).toContainEqual(expect.objectContaining({ _id: approvedRunId, status: 'completed', toolCallCount: 2 }));
      expect(store.col('agent_events').docs.filter(({ runId }: { runId: string }) => runId === approvedRunId)).toEqual([
        expect.objectContaining({ type: 'tool_call', status: 'ok', input: { requirement: home, checks: homeChecks } }),
        expect.objectContaining({ type: 'decision', status: 'ok', outputSummary: 'Empty-order check authorized' }),
        expect.objectContaining({ type: 'tool_call', status: 'ok', input: { requirement: empty, checks: emptyChecks } }),
      ]);
      const memories = store.col('agent_memories').docs;
      expect(memories).toHaveLength(2);
      expect(memories).toContainEqual(expect.objectContaining({
        subject: { type: 'project', key: `browser-requirement:${empty}` },
        status: 'active',
        content: '[clean] empty_form_identified=pass, rejection_visible=pass, order_http_400=pass',
        createdByRun: approvedRunId,
      }));
      expect(running).toHaveLength(2);
      for (const target of running) {
        expect(target.stop).toHaveBeenCalledOnce();
        await expect(fetch(target.url)).rejects.toThrow();
      }
    } finally {
      await project.dispose();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
      fs.rmSync(dataDir, { recursive: true, force: true });
    }
  }, 90_000);
});
