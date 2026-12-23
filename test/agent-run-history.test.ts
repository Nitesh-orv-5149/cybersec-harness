import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, it, vi } from 'vitest';
import { runAgentFindIssues } from '../services/backend/agent-runner.js';
import { serviceConfig } from '../services/backend/config.js';
import { Service } from '../services/backend/server.js';

vi.mock('../services/backend/agent-runner.js', () => ({ runAgentFindIssues: vi.fn() }));

it('keeps agent claims unverified even if the caller supplies an evidence object', async () => {
  const server = http.createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  const service = new Service(serviceConfig({ port }));
  service.sessions.set('example', { id: 'example' } as never);
  server.on('request', service.app());

  const updateOne = vi.fn(async () => ({}));
  const findOne = vi.fn(async () => ({ source: 'agent', classification: 'observed' }));
  const toArray = vi.fn(async () => [{ source: 'agent', classification: 'observed' }, { source: 'runtime', classification: 'observed' }]);
  vi.spyOn(service.store, 'col').mockImplementation((name) => (
    name === 'graph_findings' ? { updateOne, findOne, find: () => ({ sort: () => ({ limit: () => ({ toArray }) }) }) }
      : { find: () => ({ sort: () => ({ limit: () => ({ toArray: async () => [] }) }) }) }
  ) as never);
  const origin = `http://127.0.0.1:${port}`;
  const submit = (url: string) => fetch(origin + url, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      title: 'Speculative report', endpoint: '/invented-api-route', explanation: ['Agent claim'],
      classification: 'observed', evidence: { note: 'Self-reported' },
    }),
  });

  try {
    expect((await submit('/api/projects/example/agent/findings')).status).toBe(201);
    expect(updateOne).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({
      $set: expect.objectContaining({ classification: 'unverified' }),
    }), { upsert: true });
    const list = await fetch(origin + '/api/projects/example/findings');
    expect(await list.json()).toMatchObject([{ classification: 'unverified' }, { classification: 'observed' }]);
    const detail = await fetch(origin + '/api/projects/example/findings/legacy');
    expect(await detail.json()).toMatchObject({ finding: { classification: 'unverified' } });
    expect((await submit('/api/agent/findings')).status).toBe(201);
    const standalone = await fetch(origin + '/api/agent/findings');
    expect(await standalone.json()).toMatchObject([{ classification: 'unverified' }]);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
});

it('saves a standalone run before launching, protects active and cross-project runs, and deletes its trace', async () => {
  const server = http.createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  const service = new Service(serviceConfig({ port }));
  service.sessions.set('other', { id: 'other' } as never);
  server.on('request', service.app());

  const run = { _id: '', projectId: '', startedAt: new Date(), status: '', targetOrigin: '' };
  const events = [{ _id: 'step' }];
  const belongsToRun = (filter: { _id: string; projectId: string }) =>
    run._id !== '' && filter._id === run._id && filter.projectId === run.projectId;
  const insertOne = vi.fn(async (doc) => Object.assign(run, doc));
  const findOne = vi.fn(async (filter) => belongsToRun(filter) ? run : null);
  const findOneAndUpdate = vi.fn(async (filter, update) =>
    belongsToRun(filter) && filter.status === run.status ? Object.assign(run, update.$set) : null);
  const updateOne = vi.fn(async (filter, update) => {
    if (!belongsToRun(filter) || (filter.status?.$ne === run.status)) return { matchedCount: 0 };
    Object.assign(run, update.$set);
    return { matchedCount: 1 };
  });
  const deleteOne = vi.fn(async (filter) => {
    if (belongsToRun(filter)) run._id = '';
  });
  const deleteMany = vi.fn(async () => events.splice(0));
  vi.spyOn(service.store, 'col').mockImplementation((name) => (
    name === 'agent_runs' ? { insertOne, findOne, findOneAndUpdate, updateOne, deleteOne } : { deleteMany }
  ) as never);

  const worker = vi.mocked(runAgentFindIssues).mockImplementation(({ runId, signal }) => {
    expect(runId).toBe(run._id);
    expect(run.status).toBe('running');
    return new Promise<void>((_, reject) => signal.addEventListener('abort', () => reject(Error('cancelled')), { once: true }));
  });
  const base = `http://127.0.0.1:${port}/api/agent`;
  const start = () => fetch(`${base}/find-issues`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scope: 'Review saved observations', targetUrl: 'http://localhost:3000/' }),
  });

  try {
    expect((await start()).status).toBe(503);
    expect(worker).not.toHaveBeenCalled();
    service.store.available = true;

    const response = await start();
    expect(response.status).toBe(202);
    const { runId } = await response.json();
    expect(runId).toBe(run._id);
    expect(run.targetOrigin).toBe('http://localhost:3000');
    expect((await start()).status).toBe(409);
    expect((await fetch(`${base}/runs/${runId}`, { method: 'DELETE' })).status).toBe(409);
    expect((await fetch(`${base.replace('/api/agent', '/api/projects/other/agent')}/runs/${runId}`, { method: 'DELETE' })).status).toBe(404);
    expect(deleteMany).not.toHaveBeenCalled();

    expect((await fetch(`${base}/find-issues/cancel`, { method: 'POST' })).status).toBe(200);
    await vi.waitFor(() => expect(run.status).toBe('cancelled'));
    expect((await fetch(`${base}/runs/${runId}`, { method: 'DELETE' })).status).toBe(200);
    expect(deleteMany).toHaveBeenCalledWith({ projectId: 'local-target', runId });
    expect(run._id).toBe('');

    worker.mockRejectedValueOnce(Error('worker startup failed'));
    expect((await start()).status).toBe(202);
    await vi.waitFor(() => expect(run).toMatchObject({ status: 'failed', error: 'worker startup failed' }));

    worker.mockResolvedValueOnce(undefined);
    expect((await start()).status).toBe(202);
    await vi.waitFor(() => expect(run.status).toBe('completed'));
  } finally {
    await fetch(`${base}/find-issues/cancel`, { method: 'POST' });
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
});
