import type { Express, Request, RequestHandler, Response } from 'express';
import { z } from 'zod';
import type { ProjectSession } from '../../../workspace/project.js';
import { BrowserActionSchema } from './actions.js';

async function whileConnected<T>(res: Response, operation: (signal: AbortSignal) => Promise<T>) {
  const cancel = new AbortController();
  const onClose = () => cancel.abort();
  res.once('close', onClose);
  if (res.destroyed) cancel.abort();
  try {
    return await operation(cancel.signal);
  } finally {
    res.off('close', onClose);
  }
}

export function registerBrowserAgentRoutes(
  app: Express,
  handle: (fn: (req: Request, res: Response) => Promise<unknown>) => RequestHandler,
  project: (req: Request) => ProjectSession,
) {
  const emptyBody = z.object({}).strict();
  app.post('/api/projects/:id/browser-agent/start', handle(async (req, res) => {
    emptyBody.parse(req.body ?? {});
    const session = project(req);
    const approval = session.runApprovedForTargets();
    if (!approval.ok) throw Object.assign(new Error(approval.reason!), { status: 409 });
    return whileConnected(res, (signal) => session.browserAgent.start(signal));
  }));
  app.post('/api/projects/:id/browser-agent/:sid/action', handle(async (req, res) => {
    const action = BrowserActionSchema.parse(req.body);
    return whileConnected(res, (signal) => project(req).browserAgent.action(req.params.sid, action, signal));
  }));
  app.post('/api/projects/:id/browser-agent/:sid/close', handle(async (req) => {
    emptyBody.parse(req.body ?? {});
    return project(req).browserAgent.close(req.params.sid);
  }));
}
