// Local HTTP + WebSocket API. Binds to loopback only and rejects cross-site requests.
import { sha256 } from './util.js';
import { validateFindingReview, validateRequirementInput, validateVerificationInput } from './store/schemas.js';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import express, { type NextFunction, type Request, type Response } from 'express';
import { WebSocketServer, type WebSocket } from 'ws';
import { z } from 'zod';
import type { ServiceConfig } from './config.js';
import { Store } from './store/mongo.js';
import { ProjectSession } from './workspace/project.js';
import { GraphIndex, impactOf } from './tools/code-analysis/query.js';
import { graphFindings, SEVERITY_RANK } from './findings.js';
import { browserAvailable } from './tools/browser/playwright/scenario.js';
import { newId } from './util.js';
import { log } from './log.js';
import { AgentMemory, registerAgentRoutes, registerSessionRoutes, scrub } from './memory/service.js';
import { registerBrowserAgentRoutes } from './tools/browser/playwright/routes.js';
import { runHomepageVerification } from './browser-verification.js';
import { runAgentFindIssues } from './agent-runner.js';

const LOCAL_TARGET_HISTORY = 'local-target';

function localTargetOrigin(value: unknown) {
  const url = typeof value === 'string' && /^http:\/\/(?:localhost|127\.0\.0\.1):[0-9]{1,5}(\/.*)?$/i.test(value)
    ? URL.parse(value) : null;
  if (!url || url.port === '0') {
    throw Object.assign(new Error('Target URL must be a local app URL such as http://localhost:3000.'), { status: 400 });
  }
  return url.origin;
}

async function fetchTargetTitle(origin: string) {
  const url = new URL(localTargetOrigin(origin));
  url.hostname = '127.0.0.1';
  const page = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(4000) }).catch(() => {
    throw Object.assign(new Error('Could not reach the local app. Check that it is running.'), { status: 502 });
  });
  const reader = page.body?.getReader();
  try {
    if (page.status >= 300 && page.status < 400) {
      throw Object.assign(new Error('The app redirected its homepage.'), { status: 502 });
    }
    if (!page.ok) throw Object.assign(new Error(`The app returned HTTP ${page.status}.`), { status: 502 });

    let name: string | undefined;
    if (reader && page.headers.get('content-type')?.includes('text/html')) {
      const decoder = new TextDecoder();
      let html = '';
      let remaining = 16384;
      while (remaining > 0) {
        const { value, done } = await reader.read();
        if (done) break;
        html += decoder.decode(value.subarray(0, remaining), { stream: true });
        remaining -= value.length;
        name = /<title\b[^>]*>([^<]*)<\/title\s*>/i.exec(html)?.[1]?.trim().slice(0, 160);
        if (name || /<\/head\s*>/i.test(html)) break;
      }
    }
    return name || undefined;
  } finally {
    void reader?.cancel().catch(() => {});
  }
}

const targetProjectId = (origin: string) => `target_${sha256(origin).slice(0, 24)}`;

function presentFinding<T extends Record<string, unknown>>(finding: T) {
  return finding.source === 'agent' ? { ...finding, classification: 'unverified' } : finding;
}

interface FindIssuesJob {
  abort: AbortController;
  scope: string;
  startedAt: string;
  runId: string | null;
  done?: Promise<void>;
}

export class Service {
  readonly store: Store;
  readonly sessions = new Map<string, ProjectSession>();
  private server: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private clients = new Set<WebSocket>();
  private homepageVerification: AbortController | null = null;
  private findIssuesJobs = new Map<string, FindIssuesJob>();
  private findIssuesLastError = new Map<string, string | null>();
  private urlAgentEvents: Array<{ _id: string; type: string; title: string; detail?: string | null; severity?: string | null; tool?: string | null; endpoint?: string | null; at: string }> = [];
  private urlAgentFindings: Array<{ _id: string; title: string; explanation: string[]; suggestedNextStep?: string; severity: string; classification: 'unverified' }> = [];

  constructor(readonly cfg: ServiceConfig) {
    this.store = new Store(cfg.mongoUri, cfg.mongoDb);
    this.store.onStatus = () => this.broadcast({ kind: 'service', at: new Date().toISOString() });
  }

  broadcast(msg: unknown) {
    const s = JSON.stringify(msg);
    for (const c of this.clients) if (c.readyState === c.OPEN) c.send(s);
  }

  async addProject(root: string, monitor = true): Promise<ProjectSession> {
    const abs = path.resolve(root);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isDirectory()) throw new Error(`not a directory: ${abs}`);
    const existing = [...this.sessions.values()].find((s) => s.root === fs.realpathSync(abs));
    if (existing) { if (monitor && !existing.monitoring) await existing.startMonitoring(); return existing; }
    const s = new ProjectSession(abs, this.store, this.cfg.dataDir);
    s.on('update', (m) => this.broadcast(m));
    this.sessions.set(s.id, s);
    await s.init();
    if (monitor) await s.startMonitoring();
    return s;
  }

  private session(req: Request): ProjectSession {
    const s = this.sessions.get(String(req.params.id));
    if (!s) throw Object.assign(new Error('unknown project'), { status: 404 });
    return s;
  }

  private async saveTargetProject(origin: string, name?: string | null) {
    const projectId = targetProjectId(origin);
    const projects = this.store.col('projects');
    const key = { _id: projectId as never };
    const existing = await projects.findOne(key);
    const placeholder = existing?.name == null || existing.name === origin || existing.name === 'Standalone local app';
    if (name === undefined && placeholder && Number(new URL(origin).port || 80) !== this.cfg.port) {
      name = await fetchTargetTitle(origin).catch(() => undefined);
    }
    await projects.updateOne(
      key,
      { $setOnInsert: { root: origin, origin, name: name || origin, kind: 'target', createdAt: new Date() }, $set: { updatedAt: new Date() } },
      { upsert: true },
    );
    if (name && existing && placeholder) {
      await projects.updateOne({ ...key, name: existing.name ?? null }, { $set: { name } });
    }
    return projectId;
  }

  private async standaloneRunProject(runId: string) {
    const run = await this.store.col('agent_runs').findOne({ _id: runId as never });
    const projectId = run?.projectId;
    if (projectId === LOCAL_TARGET_HISTORY || (typeof projectId === 'string' && /^target_[a-f0-9]{24}$/.test(projectId))) return projectId;
    throw Object.assign(new Error('unknown agent run'), { status: 404 });
  }

  private async startFindIssues(scope: string, projectId?: string, targetUrl?: string, sessionId?: string) {
    if (!this.store.available) throw Object.assign(new Error('MongoDB is unavailable. Agent runs require run storage.'), { status: 503 });
    const key = projectId ?? LOCAL_TARGET_HISTORY;
    if (this.findIssuesJobs.has(key)) throw Object.assign(new Error('An agent run is already in progress.'), { status: 409 });

    const job: FindIssuesJob = { abort: new AbortController(), scope, startedAt: new Date().toISOString(), runId: null };
    this.findIssuesJobs.set(key, job);
    const memory = new AgentMemory(this.store);
    try {
      const targetOrigin = targetUrl ? URL.parse(targetUrl)?.origin : undefined;
      const savedProjectId = projectId ?? await this.saveTargetProject(localTargetOrigin(targetUrl));
      const run = await memory.startSessionRun(savedProjectId, scope.slice(0, 1000), targetOrigin, sessionId);
      job.runId = run._id;
      job.startedAt = run.startedAt.toISOString();
      this.findIssuesLastError.delete(key);
      if (!projectId) {
        this.urlAgentEvents = [];
        this.urlAgentFindings = [];
      }
      this.broadcast({ kind: 'agent', projectId, at: job.startedAt });

      job.done = this.finishFindIssues(memory, run._id, savedProjectId, run.sessionId, key, job, projectId, targetUrl);
      return { status: 'running', scope, targetUrl, startedAt: job.startedAt, projectId: savedProjectId, sessionId: run.sessionId, runId: run._id };
    } catch (error) {
      this.findIssuesJobs.delete(key);
      throw error;
    }
  }

  private async finishFindIssues(memory: AgentMemory, runId: string, savedProjectId: string, sessionId: string | undefined, key: string, job: FindIssuesJob, projectId?: string, targetUrl?: string) {
    let finish: { status: 'completed' | 'failed' | 'cancelled'; error?: string } = { status: 'completed' };
    try {
      job.abort.signal.throwIfAborted();
      await runAgentFindIssues({ projectId, sessionId, runId, port: this.cfg.port, scope: job.scope, targetUrl, signal: job.abort.signal });
    } catch (error) {
      finish = job.abort.signal.aborted
        ? { status: 'cancelled' }
        : { status: 'failed', error: scrub((error as Error).message).slice(0, 4000) };
      if (finish.error) this.findIssuesLastError.set(key, finish.error);
    } finally {
      try {
        await memory.finishRun(savedProjectId, runId, finish, true);
      } catch (error) {
        log.error(`Could not save terminal status for agent run ${runId}: ${scrub((error as Error).message)}`);
        this.findIssuesLastError.set(key, 'Could not save the final run status to MongoDB.');
      }
      this.findIssuesJobs.delete(key);
      this.broadcast({ kind: 'agent', projectId, at: new Date().toISOString() });
    }
  }

  private async resolveStandaloneRun(runId?: string, targetUrl?: string) {
    if (runId) {
      const run = await this.store.col('agent_runs').findOne({ _id: runId as never });
      if (run && (run.projectId === LOCAL_TARGET_HISTORY || (typeof run.projectId === 'string' && /^target_[a-f0-9]{24}$/.test(run.projectId)))) {
        return { projectId: String(run.projectId), sessionId: typeof run.sessionId === 'string' ? run.sessionId : undefined, runId };
      }
    }
    if (targetUrl) {
      const origin = localTargetOrigin(targetUrl);
      return { projectId: await this.saveTargetProject(origin), sessionId: undefined, runId };
    }
    return null;
  }

  private async persistAgentFinding(projectId: string, body: {
    title: string;
    severity: 'high' | 'medium' | 'low' | 'info';
    explanation: string[];
    suggestedNextStep?: string;
    tool?: string;
    endpoint?: string;
    evidence?: Record<string, unknown>;
    runId?: string;
    sessionId?: string;
  }) {
    const id = `agf_${sha256(`${projectId}|${body.tool ?? 'agent'}|${body.endpoint ?? ''}|${body.title}`).slice(0, 20)}`;
    const now = new Date();
    const cleaned = scrub(body);
    let observationId: string | undefined;
    if (cleaned.runId || (cleaned.evidence && Object.keys(cleaned.evidence).length > 0)) {
      observationId = newId('obs');
      await this.store.col('security_observations').insertOne({
        _id: observationId as never,
        projectId,
        findingId: id,
        ...(cleaned.sessionId ? { sessionId: cleaned.sessionId } : {}),
        ...(cleaned.runId ? { runId: cleaned.runId } : {}),
        source: 'agent',
        tool: cleaned.tool ?? 'agent_probe',
        ...(cleaned.endpoint ? { endpoint: cleaned.endpoint } : {}),
        severity: cleaned.severity,
        title: cleaned.title,
        evidence: cleaned.evidence ?? {},
        observedAt: now,
      } as never);
    }
    await this.store.col('graph_findings').updateOne(
      { _id: id as never },
      {
        $set: {
          projectId,
          source: 'agent',
          category: cleaned.tool ?? 'agent_probe',
          classification: 'unverified',
          severity: cleaned.severity,
          severityRank: SEVERITY_RANK[cleaned.severity],
          title: cleaned.title,
          explanation: cleaned.explanation,
          suggestedNextStep: cleaned.suggestedNextStep ?? 'Review the evidence and remediate the affected endpoint or code.',
          ...(cleaned.endpoint ? { endpoint: cleaned.endpoint } : {}),
          ...(cleaned.runId ? { lastRunId: cleaned.runId } : {}),
          ...(cleaned.sessionId ? { sessionId: cleaned.sessionId } : {}),
          ...(observationId ? { observationId } : {}),
          evidence: cleaned.evidence ?? {},
          status: 'open',
          lastSeenAt: now,
        },
        $setOnInsert: { firstSeenAt: now, nodes: [], edges: [], paths: [], locations: [], confidence: 'medium', limitations: [] },
      },
      { upsert: true },
    );
    return { id, observationId };
  }

  private findIssuesStatus(key: string) {
    const job = this.findIssuesJobs.get(key);
    return {
      running: !!job,
      scope: job?.scope ?? null,
      startedAt: job?.startedAt ?? null,
      runId: job?.runId ?? null,
      lastError: this.findIssuesLastError.get(key) ?? null,
    };
  }

  private cancelFindIssues(key: string) {
    const job = this.findIssuesJobs.get(key);
    job?.abort.abort();
    return { cancelled: !!job };
  }

  app() {
    const app = express();
    const allowedHosts = new Set([`127.0.0.1:${this.cfg.port}`, `localhost:${this.cfg.port}`]);
    app.disable('x-powered-by');
    app.use((req, res, next) => {
      // DNS-rebinding and CSRF protection for a loopback service.
      if (!allowedHosts.has(String(req.headers.host))) return res.status(403).json({ error: 'forbidden host' });
      const origin = req.headers.origin;
      if (origin && req.method !== 'GET' && !allowedHosts.has(origin.replace(/^https?:\/\//, ''))) return res.status(403).json({ error: 'cross-origin request rejected' });
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Referrer-Policy', 'no-referrer');
      next();
    });
    app.use(express.json({ limit: '2mb' }));

    const h = (fn: (req: Request, res: Response) => Promise<unknown> | unknown) =>
      (req: Request, res: Response, next: NextFunction) => Promise.resolve(fn(req, res)).then((v) => { if (!res.headersSent) res.json(v ?? { ok: true }); }).catch(next);

    app.get('/api/health', h(() => ({
      ok: true, mongo: { available: this.store.available, error: this.store.lastError }, browser: browserAvailable(),
      projects: [...this.sessions.keys()],
    })));

    app.get('/api/projects', h(() => [...this.sessions.values()].map((s) => s.status())));

    // ---- Standalone target-URL agent runs (when no local project folder is registered) ----
    const localMemory = new AgentMemory(this.store);
    const localOrigin = (req: Request) => localTargetOrigin(req.query.targetUrl);
    app.get('/api/agent/projects', h(async () => {
      if (!this.store.available) return [];
      const projects = await this.store.col('projects').find({ kind: 'target' }).sort({ updatedAt: -1 }).toArray();
      return Promise.all(projects.map(async (project) => {
        const filter = { projectId: String(project._id) };
        const sessions = this.store.col('agent_sessions');
        const runs = this.store.col('agent_runs');
        const findings = this.store.col('graph_findings');
        const [sessionCount, runCount, findingCount, session, run, finding] = await Promise.all([
          sessions.countDocuments(filter), runs.countDocuments(filter), findings.countDocuments(filter),
          sessions.findOne(filter, { sort: { createdAt: -1 } }),
          runs.findOne(filter, { sort: { startedAt: -1 } }),
          findings.findOne(filter, { sort: { lastSeenAt: -1 } }),
        ]);
        const dates = [project.updatedAt, session?.createdAt, run?.startedAt, finding?.lastSeenAt];
        const lastActivityAt = Math.max(...dates.map((date) => new Date(String(date)).getTime()).filter(Number.isFinite));
        return { id: filter.projectId, origin: project.origin ?? project.root, name: project.name,
          sessionCount, runCount, findingCount, lastActivityAt: Number.isFinite(lastActivityAt) ? new Date(lastActivityAt) : null };
      }));
    }));
    registerSessionRoutes(app, h, localMemory, '/api/agent', (req, create) =>
      create ? this.saveTargetProject(localOrigin(req)) : targetProjectId(localOrigin(req)), localOrigin);
    app.get('/api/agent/runs', h((req) => localMemory.listRuns(
      req.query.targetUrl === undefined ? LOCAL_TARGET_HISTORY : targetProjectId(localOrigin(req)),
      req.query.page, req.query.sessionId,
    )));
    app.get('/api/agent/runs/:rid', h(async (req) => localMemory.runTrace(await this.standaloneRunProject(String(req.params.rid)), String(req.params.rid))));
    app.delete('/api/agent/runs/:rid', h(async (req) => localMemory.deleteRun(await this.standaloneRunProject(String(req.params.rid)), String(req.params.rid))));
    app.post('/api/agent/runs/:rid/events', h(async (req) => localMemory.recordEvent(await this.standaloneRunProject(String(req.params.rid)), String(req.params.rid), req.body)));
    app.post('/api/agent/find-issues', h(async (req, res) => {
      const { scope, targetUrl, sessionId } = z.object({
        sessionId: z.string().trim().min(1).max(200).optional(),
        scope: z.string().trim().min(1, 'Enter a security scope to investigate.').max(2000),
        targetUrl: z.string().trim().min(1).max(500),
      }).parse(req.body ?? {});
      localTargetOrigin(targetUrl);
      const run = await this.startFindIssues(scope, undefined, targetUrl, sessionId);
      res.status(202);
      return run;
    }));

    app.get('/api/agent/find-issues/status', h(() => this.findIssuesStatus(LOCAL_TARGET_HISTORY)));
    app.post('/api/agent/find-issues/cancel', h(() => this.cancelFindIssues(LOCAL_TARGET_HISTORY)));

    app.post('/api/agent/events', h(async (req, res) => {
      const body = z.object({
        type: z.enum(['change', 'decision', 'tool_result', 'scan', 'info', 'memory']),
        endpoint: z.string().nullish(),
        tool: z.string().nullish(),
        severity: z.enum(['high', 'medium', 'low', 'info', 'unknown']).nullish(),
        title: z.string().max(500),
        detail: z.string().max(4000).nullish(),
        data: z.record(z.unknown()).nullish(),
        runId: z.string().max(200).nullish(),
        sessionId: z.string().max(200).nullish(),
        targetUrl: z.string().max(500).nullish(),
      }).parse(req.body ?? {});
      const id = newId('age');
      const now = new Date();
      const cleaned = scrub(body);
      const doc = { _id: id, at: now.toISOString(), ...cleaned };
      this.urlAgentEvents.push(doc);
      if (this.urlAgentEvents.length > 200) this.urlAgentEvents.shift();
      if (this.store.available && (cleaned.runId || cleaned.targetUrl)) {
        const ref = await this.resolveStandaloneRun(cleaned.runId ?? undefined, cleaned.targetUrl ?? undefined);
        if (ref) {
          await this.store.col('agent_activity').insertOne({
            _id: id as never,
            projectId: ref.projectId,
            ...(cleaned.sessionId ?? ref.sessionId ? { sessionId: cleaned.sessionId ?? ref.sessionId } : {}),
            ...(ref.runId ? { runId: ref.runId } : {}),
            at: now,
            type: cleaned.type,
            endpoint: cleaned.endpoint ?? null,
            tool: cleaned.tool ?? null,
            severity: cleaned.severity ?? null,
            title: cleaned.title,
            detail: cleaned.detail ?? null,
            data: cleaned.data ?? null,
          } as never);
          this.broadcast({ kind: 'agent', projectId: ref.projectId, at: now.toISOString() });
        }
      }
      res.status(202);
      return { id };
    }));

    app.get('/api/agent/events', h(async (req) => {
      const limit = Math.min(500, Number(req.query.limit) || 50);
      if (this.store.available && (typeof req.query.targetUrl === 'string' || typeof req.query.runId === 'string')) {
        const ref = await this.resolveStandaloneRun(
          typeof req.query.runId === 'string' ? req.query.runId : undefined,
          typeof req.query.targetUrl === 'string' ? req.query.targetUrl : undefined,
        );
        if (ref) {
          const filter: Record<string, unknown> = { projectId: ref.projectId };
          if (typeof req.query.sessionId === 'string' && req.query.sessionId) filter.sessionId = req.query.sessionId;
          if (typeof req.query.runId === 'string' && req.query.runId) filter.runId = req.query.runId;
          const rows = await this.store.col('agent_activity').find(filter).sort({ at: -1 }).limit(limit).toArray();
          return rows.reverse();
        }
      }
      return this.urlAgentEvents.slice(-limit);
    }));

    app.post('/api/agent/findings', h(async (req, res) => {
      const body = z.object({
        title: z.string().trim().min(1).max(300),
        severity: z.enum(['high', 'medium', 'low', 'info']).default('medium'),
        explanation: z.array(z.string().max(1000)).min(1),
        suggestedNextStep: z.string().max(1000).optional(),
        tool: z.string().max(100).optional(),
        endpoint: z.string().max(300).optional(),
        evidence: z.record(z.unknown()).optional(),
        runId: z.string().max(200).optional(),
        sessionId: z.string().max(200).optional(),
        targetUrl: z.string().max(500).optional(),
      }).parse(req.body ?? {});
      const cleaned = scrub(body);
      if (this.store.available && (cleaned.runId || cleaned.targetUrl)) {
        const ref = await this.resolveStandaloneRun(cleaned.runId, cleaned.targetUrl);
        if (ref) {
          const saved = await this.persistAgentFinding(ref.projectId, {
            ...cleaned,
            runId: ref.runId,
            sessionId: cleaned.sessionId ?? ref.sessionId,
          });
          const existing = this.urlAgentFindings.findIndex((f) => f._id === saved.id);
          const memDoc = { _id: saved.id, ...cleaned, classification: 'unverified' as const };
          if (existing >= 0) this.urlAgentFindings[existing] = memDoc;
          else this.urlAgentFindings.push(memDoc);
          this.broadcast({ kind: 'findings', projectId: ref.projectId, at: new Date().toISOString() });
          res.status(201);
          return saved;
        }
      }
      const id = `agf_${sha256(`${cleaned.tool ?? 'agent'}|${cleaned.endpoint ?? ''}|${cleaned.title}`).slice(0, 20)}`;
      const existing = this.urlAgentFindings.findIndex((f) => f._id === id);
      const doc = { _id: id, ...cleaned, classification: 'unverified' as const };
      if (existing >= 0) this.urlAgentFindings[existing] = doc;
      else this.urlAgentFindings.push(doc);
      res.status(201);
      return { id };
    }));

    app.get('/api/agent/findings', h(async (req) => {
      const { targetUrl, runId, sessionId } = req.query;
      if (typeof targetUrl !== 'string' && typeof runId !== 'string' && typeof sessionId !== 'string') {
        return this.urlAgentFindings;
      }
      if (!this.store.available) return [];
      const run = typeof runId === 'string' ? await this.store.col('agent_runs').findOne({ _id: runId as never }) : null;
      const session = typeof sessionId === 'string' ? await this.store.col('agent_sessions').findOne({ _id: sessionId as never }) : null;
      const projectId = typeof targetUrl === 'string' ? targetProjectId(localTargetOrigin(targetUrl)) : run?.projectId ?? session?.projectId;
      if (typeof projectId !== 'string' || (projectId !== LOCAL_TARGET_HISTORY && !/^target_[a-f0-9]{24}$/.test(projectId))) return [];
      if (typeof runId === 'string' && run?.projectId !== projectId) return [];
      if (typeof sessionId === 'string' && session?.projectId !== projectId) return [];
      const filter: Record<string, unknown> = { projectId, source: 'agent' };
      const scope = {
        ...(typeof sessionId === 'string' ? { sessionId } : {}),
        ...(typeof runId === 'string' ? { runId } : {}),
      };
      const evidenceByFinding = new Map<string, unknown>();
      if (scope.sessionId || scope.runId) {
        const observations = await this.store.col('security_observations').find({ ...filter, ...scope })
          .sort({ observedAt: -1 }).limit(200).toArray();
        for (const observation of observations) {
          if (typeof observation.findingId === 'string' && !evidenceByFinding.has(observation.findingId)) {
            evidenceByFinding.set(observation.findingId, observation.evidence ?? {});
          }
        }
        const latest = {
          ...(scope.sessionId ? { sessionId: scope.sessionId } : {}),
          ...(scope.runId ? { lastRunId: scope.runId } : {}),
        };
        Object.assign(filter, evidenceByFinding.size
          ? { $or: [latest, { _id: { $in: [...evidenceByFinding.keys()] } }] }
          : latest);
      }
      const rows = await this.store.col('graph_findings').find(filter).sort({ severityRank: -1, lastSeenAt: -1 }).limit(200).toArray();
      return rows.map((finding) => presentFinding({
        ...finding,
        evidence: evidenceByFinding.get(String(finding._id)) ?? finding.evidence,
      }));
    }));

    app.post('/api/local-target', h(async (req, res) => {
      const { url } = z.object({ url: z.string().trim().max(128) }).parse(req.body);
      const match = /^http:\/\/(?:localhost|127\.0\.0\.1):([0-9]{1,5})\/?$/i.exec(url);
      const port = Number(match?.[1]);
      if (!port || port > 65535 || port === this.cfg.port) {
        return res.status(400).json({ error: 'Enter a local app URL such as http://localhost:3000.' });
      }
      const origin = localTargetOrigin(url);
      const name = await fetchTargetTitle(origin);
      let warning: string | undefined;
      if (this.store.available) {
        try {
          await this.saveTargetProject(origin, name ?? null);
        } catch {
          warning = 'Connected, but the project could not be saved.';
        }
      } else {
        warning = 'Connected. MongoDB is unavailable.';
      }
      return { origin, name: name ?? new URL(origin).host, warning };
    }));

    app.post('/api/projects', h(async (req) => {
      const body = z.object({ root: z.string().min(1), monitor: z.boolean().default(true) }).parse(req.body);
      const s = await this.addProject(body.root, body.monitor);
      return s.status();
    }));

    app.get('/api/projects/:id/status', h((req) => this.session(req).status()));

    app.post('/api/projects/:id/monitoring', h(async (req) => {
      const { enabled } = z.object({ enabled: z.boolean() }).parse(req.body);
      const s = this.session(req);
      if (enabled) await s.startMonitoring(); else await s.stopMonitoring();
      return s.status();
    }));

    app.post('/api/projects/:id/refresh', h(async (req) => {
      const { full } = z.object({ full: z.boolean().default(false) }).parse(req.body ?? {});
      await this.session(req).requestRefresh(full);
      return this.session(req).status();
    }));

    app.post('/api/projects/:id/buffer', h(async (req) => {
      const body = z.object({ path: z.string().min(1), content: z.string().max(1_000_000).nullable() }).parse(req.body);
      const rel = path.posix.normalize(body.path.split(path.sep).join('/'));
      if (rel.startsWith('..') || path.isAbsolute(rel)) throw Object.assign(new Error('path must be inside the project'), { status: 400 });
      return this.session(req).setBuffer(rel, body.content);
    }));

    app.get('/api/projects/:id/graph', h((req) => {
      const s = this.session(req);
      if (!s.live) return { graph: null };
      return { graph: s.live.graph, graphVersion: s.live.graphVersion, graphHash: s.live.graphHash, sourceHash: s.live.sourceHash, lastDiff: s.live.lastDiff, lastImpact: s.live.lastImpact, lastChangedFiles: s.live.lastChangedFiles, baselineDiff: s.baselineDiff() };
    }));

    app.get('/api/projects/:id/impact', h((req) => {
      const s = this.session(req);
      const node = z.string().parse(req.query.node);
      if (!s.live) return null;
      const ix = new GraphIndex(s.live.graph);
      const impact = impactOf(ix, [node]);
      const down = ix.downstream([node]);
      const up = ix.upstream([node]);
      return { node, impact, upstream: [...up.entries()], downstream: [...down.entries()] };
    }));

    app.get('/api/projects/:id/reachability', h((req) => {
      const s = this.session(req);
      if (!s.live) return [];
      const changed = new Set(s.baselineDiff() ? [...s.baselineDiff()!.changedNodes, ...s.baselineDiff()!.addedNodes] : []);
      return graphFindings(s.live.graph, changed);
    }));

    app.get('/api/projects/:id/findings', h(async (req) => {
      const s = this.session(req);
      const status = typeof req.query.status === 'string' ? req.query.status : undefined;
      const findings = await this.store.col('graph_findings').find({ projectId: s.id, ...(status ? { status } : {}) }).sort({ status: 1, severityRank: -1, lastSeenAt: -1 }).limit(200).toArray();
      return findings.map(presentFinding);
    }));

    app.get('/api/projects/:id/findings/:fid', h(async (req) => {
      const s = this.session(req);
      const finding = await this.store.col('graph_findings').findOne({ _id: req.params.fid as never, projectId: s.id });
      const records = await this.store.col('verification_records').find({ projectId: s.id, findingId: req.params.fid }).sort({ at: -1 }).limit(50).toArray();
      return { finding: finding ? presentFinding(finding) : null, records };
    }));
        const bad = (errors: string[]) => Object.assign(new Error(errors.join('; ')), { status: 400 });

    app.get('/api/projects/:id/requirements', h(async (req) => {
      const s = this.session(req);
      return this.store.col('agent_requirements').find({ projectId: s.id }).sort({ priority: 1, updatedAt: -1 }).limit(200).toArray();
    }));

    app.post('/api/projects/:id/requirements', h(async (req) => {
      const s = this.session(req);
      const v = validateRequirementInput({ ...req.body, projectId: s.id });
      if (!v.ok) throw bad(v.errors);
      const id = `req_${sha256(`${s.id}|${v.value.title}`).slice(0, 20)}`;
      const now = new Date();
      await this.store.col('agent_requirements').updateOne(
        { _id: id as never },
        { $set: { ...v.value, updatedAt: now }, $inc: { version: 1 }, $setOnInsert: { createdAt: now } },
        { upsert: true },
      );
      return this.store.col('agent_requirements').findOne({ _id: id as never });
    }));

    app.post('/api/projects/:id/findings/:fid/review', h(async (req) => {
      const s = this.session(req);
      const body = { ...req.body, reviewedAt: req.body?.reviewedAt ? new Date(req.body.reviewedAt) : req.body?.reviewed ? new Date() : null };
      const v = validateFindingReview(body);
      if (!v.ok) throw bad(v.errors);
      const r = await this.store.col('graph_findings').updateOne({ _id: req.params.fid as never, projectId: s.id }, { $set: { review: v.value } });
      if (!r.matchedCount) throw Object.assign(new Error('unknown finding'), { status: 404 });
      return { ok: true, review: v.value };
    }));

    app.post('/api/projects/:id/verification', h(async (req) => {
      const s = this.session(req);
      const v = validateVerificationInput({ ...req.body, projectId: s.id });
      if (!v.ok) throw bad(v.errors);
      const doc = { _id: `ver_${sha256(`${Date.now()}|${v.value.findingId}|${v.value.action}`).slice(0, 20)}`, ...v.value, at: new Date() };
      await this.store.col('verification_records').insertOne(doc as never);
      return doc;
    }));

    registerAgentRoutes(app, h, this.store, (req) => this.session(req).id);
    registerBrowserAgentRoutes(app, h, (req) => this.session(req));

    // ---- dependency vulnerability scanning (external tools; never downloaded or installed by the service) ----
    app.get('/api/projects/:id/security/scanners', h(async (req) => this.session(req).deps.scanners(req.query.refresh === '1')));

    app.post('/api/projects/:id/security/dependency-scans', h(async (req, res) => {
      const { tools, trigger } = z.object({
        tools: z.array(z.enum(['osv-api', 'npm-audit', 'osv-scanner', 'trivy'])).min(1).optional(),
        trigger: z.enum(['manual', 'agent']).default('manual'),
      }).parse(req.body ?? {});
      const r = await this.session(req).deps.start(trigger, tools);
      res.status(202);
      return r;
    }));

    app.post('/api/projects/:id/security/dependency-scans/cancel', h((req) => ({ cancelled: this.session(req).deps.cancel() })));

    app.get('/api/projects/:id/security/dependency-scans', h(async (req) => {
      const s = this.session(req);
      return this.store.col('security_scan_runs').find({ projectId: s.id, category: 'dependency_vulns' }, { projection: { readiness: 0 } }).sort({ startedAt: -1 }).limit(30).toArray();
    }));

    app.get('/api/projects/:id/security/dependency-scans/:rid', h(async (req) => {
      const s = this.session(req);
      const run = await this.store.col('security_scan_runs').findOne({ _id: req.params.rid as never, projectId: s.id });
      const observations = await this.store.col('security_observations').find({ runId: req.params.rid, projectId: s.id }).limit(2000).toArray();
      return { run, observations };
    }));

    // ---- web security scanning with nuclei (Website comparison → Security changes). Every scan needs explicit confirmation. ----
    app.get('/api/projects/:id/security/web', h(async (req) => this.session(req).web.overview(req.query.refresh === '1')));

    app.post('/api/projects/:id/security/web/scans', h(async (req, res) => {
      const body = z.object({
        mode: z.enum(['snapshots', 'url']),
        url: z.string().max(2048).optional(),
        // The dashboard sends this only after the user confirmed that HTTP requests will be sent to the target.
        confirm: z.literal(true, { errorMap: () => ({ message: 'confirm must be true: every scan must be confirmed explicitly' }) }),
        trigger: z.enum(['manual']).default('manual'),
        profile: z.enum(['quick', 'standard', 'full']).optional(),
        // Ignore the incremental cache for this scan (every template runs on every input; the cache is refreshed).
        fullScan: z.boolean().optional(),
      }).refine((b) => b.mode !== 'url' || !!b.url, { message: 'url is required in url mode', path: ['url'] }).parse(req.body ?? {});
      const r = await this.session(req).web.start(body);
      res.status(r.status === 'unavailable' ? 409 : 202);
      return r;
    }));

    // Downloads/updates the public nuclei-templates (`nuclei -ut`). Network access; only on explicit confirmation.
    app.post('/api/projects/:id/security/web/templates/update', h(async (req, res) => {
      z.object({ confirm: z.literal(true, { errorMap: () => ({ message: 'confirm must be true: downloading templates must be confirmed explicitly' }) }) }).parse(req.body ?? {});
      const r = await this.session(req).web.updateTemplates();
      res.status(202);
      return r;
    }));

    app.post('/api/projects/:id/security/web/scans/cancel', h((req) => ({ cancelled: this.session(req).web.cancel() })));

    app.get('/api/projects/:id/security/web/scans', h(async (req) => {
      const s = this.session(req);
      return this.store.col('security_scan_runs').find({ projectId: s.id, category: 'web_dast' }, { projection: { 'templateSet.templateIds': 0, 'templateSet.rejectedSample': 0, 'sides.baseline.stderrTail': 0, 'sides.candidate.stderrTail': 0, 'sides.target.stderrTail': 0, 'sides.baseline.appLog': 0, 'sides.candidate.appLog': 0 } }).sort({ startedAt: -1 }).limit(30).toArray();
    }));

    app.get('/api/projects/:id/security/web/scans/:rid', h(async (req) => {
      const s = this.session(req);
      const run = await this.store.col('security_scan_runs').findOne({ _id: req.params.rid as never, projectId: s.id, category: 'web_dast' }, { projection: { 'templateSet.templateIds': 0 } });
      if (!run) throw Object.assign(new Error('scan not found'), { status: 404 });
      const observations = await this.store.col('security_observations').find({ runId: req.params.rid, projectId: s.id }).limit(5000).toArray();
      const ids = [...new Set([...(run.findingIds ?? []), ...(run.comparison?.absent ?? []), ...(run.comparison?.baseline ?? []), ...observations.map((o) => o.findingId)])];
      const findings = await this.store.col('graph_findings').find({ projectId: s.id, _id: { $in: ids as never[] } }).toArray();
      return { run, observations, findings };
    }));

    app.get('/api/projects/:id/security/summary', h(async (req) => this.store.dependencySummary(this.session(req).id)));

    // ---- AI agent activity log (the LLM orchestrator reports its decisions and tool runs here) ----
    app.post('/api/projects/:id/agent/events', h(async (req, res) => {
      const s = this.session(req);
      const body = z.object({
        type: z.enum(['change', 'decision', 'tool_result', 'scan', 'info', 'memory']),
        endpoint: z.string().nullish(),
        tool: z.string().nullish(),
        severity: z.enum(['high', 'medium', 'low', 'info', 'unknown']).nullish(),
        title: z.string().max(500),
        detail: z.string().max(4000).nullish(),
        data: z.record(z.unknown()).nullish(),
        runId: z.string().max(200).nullish(),
        sessionId: z.string().max(200).nullish(),
      }).parse(req.body ?? {});
      const doc = { _id: newId('age') as never, projectId: s.id, at: new Date(), ...scrub(body) };
      await this.store.col('agent_activity').insertOne(doc);
      this.broadcast({ kind: 'agent', projectId: s.id, at: new Date().toISOString() });
      res.status(202);
      return { id: doc._id };
    }));

    app.get('/api/projects/:id/agent/events', h(async (req) => {
      const s = this.session(req);
      const limit = Math.min(500, Number(req.query.limit) || 200);
      const rows = await this.store.col('agent_activity').find({ projectId: s.id }).sort({ at: -1 }).limit(limit).toArray();
      return rows.reverse(); // oldest-first for a readable log
    }));

    app.post('/api/projects/:id/agent/verify-homepage', h(async (req) => {
      z.object({}).strict().parse(req.body ?? {});
      const s = this.session(req);
      const approval = s.runApprovedForTargets();
      if (s.name !== 'sample-app') throw Object.assign(new Error('This homepage verification requires the sample-app project.'), { status: 409 });
      if (!approval.ok) throw Object.assign(new Error(approval.reason!), { status: 409 });
      if (this.homepageVerification) throw Object.assign(new Error('Homepage verification is already running.'), { status: 409 });
      if (!this.store.available) throw Object.assign(new Error('MongoDB is unavailable. Verification requires run storage.'), { status: 503 });
      const controller = new AbortController();
      this.homepageVerification = controller;
      try {
        await runHomepageVerification(s.id, this.cfg.port, controller.signal);
        return { status: 'completed' };
      } finally {
        this.homepageVerification = null;
      }
    }));

    app.post('/api/projects/:id/agent/events/clear', h(async (req) => {
      const s = this.session(req);
      const { deletedCount } = await this.store.col('agent_activity').deleteMany({ projectId: s.id });
      this.broadcast({ kind: 'agent', projectId: s.id, at: new Date().toISOString() });
      return { deleted: deletedCount };
    }));

    app.post('/api/projects/:id/agent/find-issues', h(async (req, res) => {
      const s = this.session(req);
      const { scope, targetUrl, sessionId } = z.object({
        sessionId: z.string().trim().min(1).max(200).optional(),
        scope: z.string().trim().min(1, 'Enter a security scope to investigate.').max(2000),
        targetUrl: z.string().trim().max(500).optional(),
      }).parse(req.body ?? {});

      const run = await this.startFindIssues(scope, s.id, targetUrl || undefined, sessionId);
      res.status(202);
      return run;
    }));

    app.get('/api/projects/:id/agent/find-issues/status', h((req) => this.findIssuesStatus(this.session(req).id)));
    app.post('/api/projects/:id/agent/find-issues/cancel', h((req) => this.cancelFindIssues(this.session(req).id)));

    app.post('/api/projects/:id/agent/findings', h(async (req, res) => {
      const s = this.session(req);
      const body = z.object({
        title: z.string().trim().min(1).max(300),
        severity: z.enum(['high', 'medium', 'low', 'info']).default('medium'),
        explanation: z.array(z.string().max(1000)).min(1),
        suggestedNextStep: z.string().max(1000).optional(),
        tool: z.string().max(100).optional(),
        endpoint: z.string().max(300).optional(),
        evidence: z.record(z.unknown()).optional(),
        runId: z.string().max(200).optional(),
        sessionId: z.string().max(200).optional(),
      }).parse(req.body ?? {});
      const saved = await this.persistAgentFinding(s.id, body);
      this.broadcast({ kind: 'findings', projectId: s.id, at: new Date().toISOString() });
      res.status(201);
      return saved;
    }));

    app.get('/api/projects/:id/findings/:fid/observations', h(async (req) => {
      const s = this.session(req);
      return this.store.col('security_observations').find({ projectId: s.id, findingId: req.params.fid }).sort({ observedAt: -1 }).limit(200).toArray();
    }));

    // ---- other scan kinds: API testing, web scanning, templates, source code, secrets, IaC ----
    const scanOf = (req: Request) => {
      const sc = this.session(req).scans.get(req.params.kind as never);
      if (!sc) throw Object.assign(new Error(`unknown scan kind '${req.params.kind}'`), { status: 404 });
      return sc;
    };
    app.get('/api/projects/:id/security/kinds', h(async (req) => {
      const s = this.session(req);
      return Promise.all([...s.scans.values()].map(async (sc) => ({ ...sc.status(), tools: await sc.tools(req.query.refresh === '1') })));
    }));
    app.get('/api/projects/:id/security/kinds/:kind', h(async (req) => { const sc = scanOf(req); return { ...sc.status(), tools: await sc.tools(req.query.refresh === '1') }; }));
    app.post('/api/projects/:id/security/kinds/:kind/runs', h(async (req, res) => {
      const body = z.object({ confirmActive: z.boolean().optional(), mode: z.string().max(40).optional() }).parse(req.body ?? {});
      const r = await scanOf(req).start(body, 'manual');
      res.status(202);
      return r;
    }));
    app.post('/api/projects/:id/security/kinds/:kind/cancel', h((req) => ({ cancelled: scanOf(req).cancel() })));
    app.get('/api/projects/:id/security/kinds/:kind/runs', h(async (req) => {
      const s = this.session(req);
      const sc = scanOf(req);
      return this.store.col('security_scan_runs').find({ projectId: s.id, category: sc.kind.category }, { projection: { readiness: 0, 'target.log': 0 } }).sort({ startedAt: -1 }).limit(30).toArray();
    }));
    app.get('/api/projects/:id/security/runs/:rid', h(async (req) => {
      const s = this.session(req);
      const run = await this.store.col('security_scan_runs').findOne({ _id: req.params.rid as never, projectId: s.id });
      const observations = await this.store.col('security_observations').find({ runId: req.params.rid, projectId: s.id }).limit(2000).toArray();
      return { run, observations };
    }));

    app.post('/api/projects/:id/baseline', h(async (req) => this.session(req).markBaseline()));

    app.post('/api/projects/:id/approve-run', h(async (req) => {
      const { hash } = z.object({ hash: z.string() }).parse(req.body);
      await this.session(req).approveRunConfig(hash);
      return this.session(req).status();
    }));

    app.post('/api/projects/:id/verify', h(async (req, res) => {
      const r = await this.session(req).verify('manual');
      if (r.error) res.status(409);
      return r;
    }));

    app.post('/api/projects/:id/verify/cancel', h((req) => ({ cancelled: this.session(req).cancelVerification() })));

    app.get('/api/projects/:id/browser-runs', h(async (req) => {
      const s = this.session(req);
      return this.store.col('browser_runs').find({ projectId: s.id }, { projection: { 'sides.baseline.log': 0, 'sides.candidate.log': 0 } }).sort({ startedAt: -1 }).limit(50).toArray();
    }));

    app.get('/api/projects/:id/browser-runs/:rid', h(async (req) => {
      const s = this.session(req);
      const run = await this.store.col('browser_runs').findOne({ _id: req.params.rid as never, projectId: s.id });
      const results = await this.store.col('browser_results').find({ browserRunId: req.params.rid }).toArray();
      const comparison = await this.store.col('comparisons').findOne({ browserRunId: req.params.rid });
      return { run, results, comparison };
    }));

    app.get('/api/projects/:id/history', h(async (req) => {
      const s = this.session(req);
      const q = { projectId: s.id };
      const [events, snapshots, analysisRuns, browserRuns, comparisons, verifications, graphs, scenarioHistory, summary] = await Promise.all([
        this.store.col('file_events').find(q).sort({ receivedAt: -1 }).limit(100).toArray(),
        this.store.col('source_snapshots').find(q, { projection: { manifest: 0 } }).sort({ createdAt: -1 }).limit(50).toArray(),
        this.store.col('analysis_runs').find(q, { projection: { impact: 0, diff: 0 } }).sort({ startedAt: -1 }).limit(100).toArray(),
        this.store.col('browser_runs').find(q, { projection: { 'sides.baseline.log': 0, 'sides.candidate.log': 0 } }).sort({ startedAt: -1 }).limit(50).toArray(),
        this.store.col('comparisons').find(q, { projection: { items: 0 } }).sort({ createdAt: -1 }).limit(50).toArray(),
        this.store.col('verification_records').find(q).sort({ at: -1 }).limit(100).toArray(),
        this.store.col('graph_snapshots').find(q, { projection: { graph: 0 } }).sort({ createdAt: -1 }).limit(50).toArray(),
        this.store.scenarioHistory(s.id),
        this.store.dashboardSummary(s.id),
      ]);
      return { events, snapshots, analysisRuns, browserRuns, comparisons, verifications, graphs, scenarioHistory, summary };
    }));

    app.get('/api/projects/:id/analysis-runs/:rid', h(async (req) => {
      const s = this.session(req);
      return this.store.col('analysis_runs').findOne({ _id: req.params.rid as never, projectId: s.id });
    }));

    app.get('/api/projects/:id/source', h((req) => {
      const s = this.session(req);
      const file = z.string().parse(req.query.file);
      const line = Number(req.query.line || 1);
      const abs = path.resolve(s.root, file);
      if (!abs.startsWith(s.root + path.sep) || /(^|\/)(\.env|node_modules|\.git)(\/|$|\.)/.test(file)) throw Object.assign(new Error('not allowed'), { status: 403 });
      if (!fs.existsSync(abs)) throw Object.assign(new Error('file not found'), { status: 404 });
      const lines = fs.readFileSync(abs, 'utf8').split('\n');
      const from = Math.max(1, line - 6);
      const to = Math.min(lines.length, line + 14);
      return { file, from, to, line, lines: lines.slice(from - 1, to) };
    }));

    // Ask connected IDE clients to reveal a location.
    app.post('/api/projects/:id/open-in-editor', h((req) => {
      const body = z.object({ file: z.string(), line: z.number().int().positive() }).parse(req.body);
      const s = this.session(req);
      this.broadcast({ kind: 'open-in-editor', projectId: s.id, root: s.root, file: body.file, line: body.line });
      return { sent: true };
    }));

    app.get('/api/projects/:id/artifacts/*', (req, res) => {
      try {
        const s = this.session(req);
        const rel = String((req.params as Record<string, string>)[0] ?? '');
        const abs = s.artifactPath(rel);
        if (!abs || !(abs.endsWith('.png') || abs.endsWith('.redacted.jsonl'))) return res.status(404).end();
        res.setHeader('Cache-Control', 'private, max-age=31536000, immutable');
        res.sendFile(abs);
      } catch { res.status(404).end(); }
    });

    if (fs.existsSync(this.cfg.dashboardDir)) {
      app.use(express.static(this.cfg.dashboardDir));
      app.get(/^\/(?!api\/).*/, (_req, res) => res.sendFile(path.join(this.cfg.dashboardDir, 'index.html')));
    } else {
      app.get('/', (_req, res) => res.type('text/plain').send('Dashboard not built. Run: npm run build'));
    }

    app.use((err: Error & { status?: number }, _req: Request, res: Response, _next: NextFunction) => {
      void _next;
      if (err instanceof z.ZodError) return res.status(400).json({ error: 'invalid request', issues: err.issues });
      const unavailable = err.name === 'StoreUnavailableError' || /^Mongo(Network|ServerSelection|NotConnected|Topology)/.test(err.name);
      const status = err.status ?? (unavailable ? 503 : 500);
      if (status >= 500) log.error(`request failed: ${err.message}`);
      res.status(status).json({ error: err.message });
    });
    return app;
  }

  async start() {
    await this.store.connect();
    if (this.store.available) this.store.watchCollection('graph_findings', (e) => this.broadcast({ kind: 'findings', projectId: e.projectId, at: new Date().toISOString(), payload: { source: 'change-stream', op: e.op } }));
    const app = this.app();
    this.server = http.createServer(app);
    this.wss = new WebSocketServer({ noServer: true });
    this.server.on('upgrade', (req, socket, head) => {
      const host = String(req.headers.host);
      const origin = req.headers.origin;
      const ok = host === `127.0.0.1:${this.cfg.port}` || host === `localhost:${this.cfg.port}`;
      const originOk = !origin || origin.replace(/^https?:\/\//, '') === host;
      if (!ok || !originOk || req.url !== '/ws') { socket.destroy(); return; }
      this.wss!.handleUpgrade(req, socket, head, (ws) => {
        this.clients.add(ws);
        ws.on('close', () => this.clients.delete(ws));
      });
    });
    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(this.cfg.port, this.cfg.host, () => resolve());
    });
    log.info(`service listening on http://${this.cfg.host}:${this.cfg.port}`);
  }

  async stop() {
    this.homepageVerification?.abort();
    for (const job of this.findIssuesJobs.values()) job.abort.abort();
    for (const s of this.sessions.values()) await s.dispose();
    for (const c of this.clients) c.close();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    await Promise.all([...this.findIssuesJobs.values()].map((job) => job.done));
    await this.store.close();
  }
}
