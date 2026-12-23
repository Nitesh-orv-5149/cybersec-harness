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
  const insertObservation = vi.fn(async () => ({}));
  const findOne = vi.fn(async () => ({ source: 'agent', classification: 'observed' }));
  const toArray = vi.fn(async () => [{ source: 'agent', classification: 'observed' }, { source: 'runtime', classification: 'observed' }]);
  vi.spyOn(service.store, 'col').mockImplementation((name) => (
    name === 'graph_findings' ? { updateOne, findOne, find: () => ({ sort: () => ({ limit: () => ({ toArray }) }) }) }
      : name === 'security_observations' ? { insertOne: insertObservation, find: () => ({ sort: () => ({ limit: () => ({ toArray: async () => [] }) }) }) }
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
    expect(insertObservation).toHaveBeenCalledWith(expect.objectContaining({
      projectId: 'example',
      source: 'agent',
      evidence: { note: 'Self-reported' },
    }));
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
  service.sessions.set('other', { id: 'other', status: () => ({ id: 'other' }) } as never);
  server.on('request', service.app());

  type Doc = Record<string, any>;
  const rows: Record<string, Doc[]> = {
    projects: [], agent_sessions: [], agent_events: [], graph_findings: [], security_observations: [],
    agent_runs: [{ _id: 'legacy', projectId: 'local-target', status: 'completed', startedAt: new Date(0) }],
  };
  const matches = (doc: Doc, filter: Doc): boolean => Object.entries(filter).every(([key, value]) => {
    if (key === '$or') return value.some((branch: Doc) => matches(doc, branch));
    if (value && typeof value === 'object') {
      if ('$in' in value) return value.$in.includes(doc[key]);
      if ('$ne' in value) return doc[key] !== value.$ne;
      return (key in doc) === value.$exists;
    }
    return doc[key] === value;
  });
  vi.spyOn(service.store, 'col').mockImplementation((name) => {
    const docs = rows[name];
    const find = (filter: Doc) => docs.filter((doc) => matches(doc, filter));
    const remove = (filter: Doc) => { rows[name] = docs.filter((doc) => !matches(doc, filter)); };
    return {
      insertOne: async (doc: Doc) => docs.push(doc),
      findOne: async (filter: Doc) => find(filter).at(-1) ?? null,
      countDocuments: async (filter: Doc) => find(filter).length,
      find: (filter: Doc) => {
        const found = find(filter).reverse();
        const cursor = {
          sort: () => cursor, skip: () => cursor, limit: () => cursor, project: () => found,
          toArray: async () => found,
        };
        return cursor;
      },
      findOneAndUpdate: async (filter: Doc, update: Doc) => {
        const doc = find(filter)[0];
        return doc ? Object.assign(doc, update.$set) : null;
      },
      updateOne: async (filter: Doc, update: Doc, options?: Doc) => {
        let doc = find(filter)[0];
        if (!doc && options?.upsert) {
          doc = { ...filter, ...update.$setOnInsert };
          docs.push(doc);
        }
        if (!doc) return { matchedCount: 0 };
        Object.assign(doc, update.$set);
        return { matchedCount: 1 };
      },
      deleteOne: async (filter: Doc) => remove(filter),
      deleteMany: async (filter: Doc) => remove(filter),
    } as never;
  });

  const worker = vi.mocked(runAgentFindIssues).mockImplementation(({ runId, signal }) => {
    expect(rows.agent_runs.find((doc) => doc._id === runId)?.status).toBe('running');
    return new Promise<void>((_, reject) => signal.addEventListener('abort', () => reject(Error('cancelled')), { once: true }));
  });
  const base = `http://127.0.0.1:${port}/api/agent`;
  const start = (sessionId?: string, targetUrl = 'http://localhost:3000/') => fetch(`${base}/find-issues`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scope: 'Review saved observations', targetUrl, sessionId }),
  });

  const originalFetch = globalThis.fetch;
  const homepage = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    if (input instanceof URL && input.origin === 'http://127.0.0.1:3000') {
      expect(init?.redirect).toBe('manual');
      return Promise.resolve(new Response('<title>OWASP Juice Shop</title>', { headers: { 'content-type': 'text/html' } }));
    }
    if (input instanceof URL && input.origin === 'http://127.0.0.1:3001') {
      return Promise.reject(new Error('Unreachable fixture'));
    }
    return originalFetch(input, init);
  });

  try {
    expect((await start()).status).toBe(503);
    expect(worker).not.toHaveBeenCalled();
    service.store.available = true;

    const connect = () => fetch(base.replace('/api/agent', '/api/local-target'), {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://localhost:3000' }),
    });
    expect(await (await connect()).json()).toMatchObject({ name: 'OWASP Juice Shop', origin: 'http://localhost:3000' });
    expect(rows.projects[0].name).toBe('OWASP Juice Shop');
    const createdAt = rows.projects[0].createdAt;
    rows.projects[0].name = 'http://localhost:3000';
    const response = await start();
    expect(response.status).toBe(202);
    const { runId, projectId, sessionId } = await response.json();
    const query = '?targetUrl=http%3A%2F%2Flocalhost%3A3000';
    const session = `${base}/sessions/${sessionId}${query}`;
    expect(rows.projects).toMatchObject([{ _id: projectId, root: 'http://localhost:3000', name: 'OWASP Juice Shop', createdAt }]);
    rows.projects[0].name = 'Standalone local app';
    expect((await connect()).status).toBe(200);
    expect(rows.projects[0].name).toBe('OWASP Juice Shop');
    rows.graph_findings.push({
      _id: 'saved-finding', projectId, sessionId, lastRunId: runId, source: 'agent', classification: 'observed',
    });
    expect(await (await fetch(`${base}/projects`)).json()).toMatchObject([{
      id: projectId, name: 'OWASP Juice Shop', sessionCount: 1, runCount: 1, findingCount: 1,
      lastActivityAt: expect.any(String),
    }]);
    expect(await (await fetch(base.replace('/api/agent', '/api/projects'))).json()).toEqual([{ id: 'other' }]);
    for (const filter of [query, `${query}&sessionId=${sessionId}`, `?runId=${runId}`, `?sessionId=${sessionId}`]) {
      expect(await (await fetch(`${base}/findings${filter}`)).json()).toMatchObject([
        { _id: 'saved-finding', classification: 'unverified' },
      ]);
    }
    expect(rows.agent_sessions).toMatchObject([{ _id: sessionId, projectId, title: 'Review saved observations' }]);
    expect(rows.agent_runs.at(-1)).toMatchObject({ _id: runId, sessionId, projectId });
    rows.graph_findings[0].lastRunId = 'newer-run';
    rows.security_observations.push({
      findingId: 'saved-finding', projectId, sessionId, runId, source: 'agent', evidence: { summary: 'Earlier observation' },
    });
    expect(await (await fetch(`${base}/findings?runId=${runId}`)).json()).toMatchObject([
      { _id: 'saved-finding', classification: 'unverified', evidence: { summary: 'Earlier observation' } },
    ]);
    expect((await start()).status).toBe(409);
    expect((await fetch(session, { method: 'DELETE' })).status).toBe(409);
    expect((await fetch(`${base}/runs/${runId}`, { method: 'DELETE' })).status).toBe(409);
    const other = base.replace('/api/agent', '/api/projects/other/agent');
    expect((await fetch(`${other}/runs/${runId}`, { method: 'DELETE' })).status).toBe(404);
    expect((await fetch(`${base}/runs/${runId}/events`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'plan', seq: 1 }),
    })).status).toBe(200);

    expect((await fetch(`${base}/find-issues/cancel`, { method: 'POST' })).status).toBe(200);
    await vi.waitFor(() => expect(rows.agent_runs.at(-1)?.status).toBe('cancelled'));
    expect((await start(sessionId, 'http://localhost:3001/')).status).toBe(404);

    worker.mockRejectedValueOnce(Error('worker startup failed'));
    const reused = await start(sessionId);
    expect(reused.status).toBe(202);
    expect(await reused.json()).toMatchObject({ sessionId, projectId });
    await vi.waitFor(() => expect(rows.agent_runs.at(-1)).toMatchObject({ status: 'failed', error: 'worker startup failed' }));

    worker.mockResolvedValueOnce(undefined);
    const fresh = await start();
    expect(fresh.status).toBe(202);
    expect((await fresh.json()).sessionId).not.toBe(sessionId);
    await vi.waitFor(() => expect(rows.agent_runs.at(-1)?.status).toBe('completed'));
    expect(rows.projects.filter((doc) => doc._id === projectId)).toHaveLength(1);
    expect(await (await fetch(`${base}/sessions${query}`)).json()).toHaveLength(2);
    expect(await (await fetch(session)).json()).toMatchObject({ session: { runCount: 2 } });
    expect(await (await fetch(`${base}/runs${query}&sessionId=${sessionId}`)).json()).toHaveLength(2);
    expect((await fetch(session, { method: 'DELETE' })).status).toBe(200);
    expect(rows.agent_events).toHaveLength(0);
    expect(rows.agent_runs.filter((doc) => doc.sessionId === sessionId)).toHaveLength(0);
    expect(await (await fetch(`${base}/runs`)).json()).toMatchObject([{ _id: 'legacy' }]);
    expect(await (await fetch(`${base}/runs/legacy`)).json()).toMatchObject({ run: { _id: 'legacy' }, events: [] });

    const created = await fetch(`${other}/sessions`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Folder session' }),
    });
    expect(created.status).toBe(201);
    const folder = await created.json();
    expect(folder).toMatchObject({ projectId: 'other', title: 'Folder session', runCount: 0 });
    expect((await start(folder._id)).status).toBe(404);
    expect(await (await fetch(`${other}/sessions`)).json()).toMatchObject([{ _id: folder._id }]);
  } finally {
    await fetch(`${base}/find-issues/cancel`, { method: 'POST' });
    homepage.mockRestore();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
});
