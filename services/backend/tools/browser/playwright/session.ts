import path from 'node:path';
import { randomUUID } from 'node:crypto';
import type { Browser } from 'playwright';
import { browserAvailable, launchBrowser } from './scenario.js';
import { log } from '../../../log.js';
import type { ManagedTarget } from '../../security/shared/scan/types.js';
import { redact } from '../../../util.js';
import { executeBrowserAction, type BrowserAction } from './actions.js';
import { BrowserObserver } from './observe.js';
import { applyBrowserScope, scopedUrl, SCOPE_BLOCKED_HEADER, startBrowserScope } from './scope.js';
import { BrowserTelemetry } from './telemetry.js';

const SESSION_TIMEOUT_MS = 10 * 60_000;
const NAVIGATION_TIMEOUT_MS = 8_000;
const ACTION_TIMEOUT_MS = 5_000;
const OPERATION_TIMEOUT_MS = 15_000;

function sessionError(status: number, message: string) {
  return Object.assign(new Error(message), { status });
}

interface ActiveSession {
  id: string;
  abort: AbortController;
  timeout?: NodeJS.Timeout;
  target?: ManagedTarget;
  browser?: Browser;
  scope?: Awaited<ReturnType<typeof startBrowserScope>>;
  setup?: ReturnType<BrowserAgentSessions['setup']>;
  closing?: Promise<void>;
  busy: boolean;
}

export class BrowserAgentSessions {
  private active?: ActiveSession;
  private disposed = false;

  constructor(
    private readonly projectDir: string,
    private readonly startTarget: (signal: AbortSignal) => Promise<ManagedTarget>,
    private readonly masks: () => string[],
  ) {}

  private async setup(state: ActiveSession) {
    const signal = state.abort.signal;
    state.target = await this.startTarget(signal);
    signal.throwIfAborted();
    const scope = state.scope = await startBrowserScope(state.target.url);
    signal.throwIfAborted();
    const browser = state.browser = await launchBrowser({
      ...scope.launchOptions,
      ...(browserAvailable().ok ? {} : { channel: 'chrome' }),
    });
    signal.throwIfAborted();
    browser.on('disconnected', () => void this.release(state));
    const context = await browser.newContext({ serviceWorkers: 'block', acceptDownloads: false });
    context.setDefaultTimeout(ACTION_TIMEOUT_MS);
    context.setDefaultNavigationTimeout(NAVIGATION_TIMEOUT_MS);
    await applyBrowserScope(context, scope.origin);
    const page = await context.newPage();
    context.on('page', (popup) => void popup.close().catch(() => {}));
    const masks = [...this.masks()];
    const observation = new BrowserObserver(page, masks);
    const telemetry = new BrowserTelemetry(page, scope.origin);
    let blockedNavigation = false;
    page.on('response', (response) => {
      if (response.request().isNavigationRequest() && response.headers()[SCOPE_BLOCKED_HEADER]) blockedNavigation = true;
    });
    const ensurePageInScope = () => {
      if (blockedNavigation) throw sessionError(403, 'navigation is outside the browser session origin');
      return scopedUrl(page.url(), scope.origin);
    };
    let lastObservedUrl = scope.origin;
    const observe = async () => {
      ensurePageInScope();
      const current = await observation.observe();
      lastObservedUrl = ensurePageInScope().href;
      return current;
    };
    const recover = async () => {
      try {
        ensurePageInScope();
      } catch {
        blockedNavigation = false;
        await page.goto(lastObservedUrl, { waitUntil: 'domcontentloaded', timeout: 3_000 });
        ensurePageInScope();
      }
    };
    const navigate = async (value: string) => {
      const url = scopedUrl(value, scope.origin);
      await page.goto(url.href, { waitUntil: 'domcontentloaded' });
      ensurePageInScope();
    };
    const back = async () => {
      await page.goBack({ waitUntil: 'domcontentloaded' });
      ensurePageInScope();
    };
    await navigate('/');
    return { page, masks, observation, telemetry, ensurePageInScope, observe, recover, navigate, back };
  }

  async start(cancel: AbortSignal) {
    if (this.disposed) throw sessionError(503, 'the project is shutting down');
    if (this.active) throw sessionError(409, 'a browser session is already open for this project');
    cancel.throwIfAborted();
    const state: ActiveSession = { id: randomUUID(), abort: new AbortController(), busy: true };
    this.active = state;
    state.timeout = setTimeout(() => void this.release(state), SESSION_TIMEOUT_MS);
    state.timeout.unref();
    const onCancel = () => void this.release(state);
    cancel.addEventListener('abort', onCancel, { once: true });
    try {
      state.setup = this.setup(state);
      const { observe } = await state.setup;
      return await this.bounded(state, async () => {
        const current = await observe();
        state.abort.signal.throwIfAborted();
        return { sessionId: state.id, observation: current };
      });
    } catch (error) {
      await this.release(state);
      throw sessionError(422, this.errorMessage(error));
    } finally {
      state.busy = false;
      cancel.removeEventListener('abort', onCancel);
    }
  }

  async action(id: string, action: BrowserAction, cancel: AbortSignal) {
    const state = this.lookup(id);
    if (state.busy) throw sessionError(409, 'a browser operation is already running');
    cancel.throwIfAborted();
    state.busy = true;
    const onCancel = () => void this.release(state);
    cancel.addEventListener('abort', onCancel, { once: true });
    try {
      return await this.bounded(state, async () => {
        const tools = await state.setup!;
        tools.ensurePageInScope();
        const artifactPath = `browser-agent/${state.id}/${randomUUID()}.png`;
        const result = await executeBrowserAction(action, {
          ...tools, screenshotPath: path.join(this.projectDir, artifactPath), artifactPath,
        });
        const observation = await tools.observe();
        state.abort.signal.throwIfAborted();
        return { observation, ...(Object.keys(result).length ? { result } : {}) };
      });
    } catch (error) {
      if (!state.abort.signal.aborted) {
        const tools = await state.setup!;
        await tools.recover().catch(() => this.release(state));
      }
      const status = (error as { status?: unknown } | null)?.status;
      if (status === 403 || status === 410) throw error;
      throw sessionError(422, this.errorMessage(error));
    } finally {
      state.busy = false;
      cancel.removeEventListener('abort', onCancel);
    }
  }

  async close(id: string) {
    await this.release(this.lookup(id));
    return { closed: true };
  }

  async dispose() {
    this.disposed = true;
    if (this.active) await this.release(this.active);
  }

  private errorMessage(error: unknown) {
    return redact(error instanceof Error ? error.message : String(error)).split('\n')[0].slice(0, 300);
  }

  private async bounded<T>(state: ActiveSession, operation: () => Promise<T>) {
    const timeout = setTimeout(() => void this.release(state), OPERATION_TIMEOUT_MS);
    try {
      return await operation();
    } finally {
      clearTimeout(timeout);
    }
  }

  private lookup(id: string) {
    if (this.active?.id !== id || this.active.closing) throw sessionError(404, 'unknown browser session');
    return this.active;
  }

  private release(state: ActiveSession): Promise<void> {
    return state.closing ??= (async () => {
      clearTimeout(state.timeout);
      state.abort.abort();
      await state.browser?.close().catch(() => {});
      await state.setup?.catch(() => {});
      const cleanup = await Promise.allSettled([state.browser?.close(), state.scope?.close(), state.target?.stop()]);
      for (const result of cleanup) {
        if (result.status === 'rejected') log.warn('browser session cleanup failed', this.errorMessage(result.reason));
      }
      if (this.active === state) this.active = undefined;
    })();
  }
}
