import type { Page, Request } from 'playwright';
import { redact } from '../../../util.js';

const BUFFER_SIZE = 40;
export const PRIVATE_REGIONS = 'input, textarea, select, [contenteditable], [data-private], [data-sensitive], iframe';

export function browserText(value: string, limit: number): string {
  return redact(value).replace(/\b(password|passwd|token|secret|api[_ -]?key|authorization|cookie)\s*:\s*[^\s,;]+/gi, '$1: ***')
    .replace(/https?:\/\/[^\s<>"']+/gi, (url) => safeBrowserPath(url))
    .replace(/\s+/g, ' ').trim().slice(0, limit);
}

export function safeBrowserPath(value: string): string {
  try {
    return new URL(value).pathname.split('/').map((part) => {
      const decoded = decodeURIComponent(part);
      return !/^[a-z0-9_.~-]{0,48}$/i.test(decoded) || /\d{5,}|[a-z\d_-]{24,}/i.test(decoded) ? '[redacted]' : part;
    }).join('/').slice(0, 200);
  } catch {
    return '[redacted]';
  }
}

function append<T>(items: T[], item: T): void {
  items.push(item);
  if (items.length > BUFFER_SIZE) items.shift();
}

interface ConsoleEntry { level: string; text?: string; path?: string; line?: number }
interface NetworkEntry { method: string; path: string; type: string; status: number | null }

function consoleText(value: string): string {
  // A private field can appear anywhere in an unstructured argument, including JSON or a stack.
  if (/\b(password|passwd|passphrase|token|secret|credentials?|api[_ -]?key|authorization|cookies?|session[_ -]?id|bearer)\b/i.test(value)) {
    return '[redacted sensitive message]';
  }
  return browserText(value.replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, '[redacted]'), 180);
}

export class BrowserTelemetry {
  private consoleEntries: ConsoleEntry[] = [];
  private networkEntries: NetworkEntry[] = [];

  constructor(private readonly page: Page, origin: string) {
    const sameOrigin = (value: string) => URL.canParse(value) && new URL(value).origin === origin;
    page.on('console', (message) => {
      const location = message.location();
      const entry: ConsoleEntry = { level: message.type(), text: consoleText(message.text()) };
      if (sameOrigin(location.url)) {
        entry.path = safeBrowserPath(location.url);
        entry.line = location.lineNumber + 1;
      }
      append(this.consoleEntries, entry);
    });
    page.on('pageerror', () => append(this.consoleEntries, { level: 'pageerror' }));
    const capture = (request: Request, status: number | null) => {
      if (!sameOrigin(request.url())) return;
      const method = request.method();
      append(this.networkEntries, {
        method: /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(method) ? method : 'OTHER',
        path: safeBrowserPath(request.url()), type: request.resourceType(), status,
      });
    };
    page.on('response', (response) => capture(response.request(), response.status()));
    page.on('requestfailed', (request) => capture(request, null));
  }

  console(): ConsoleEntry[] { return [...this.consoleEntries]; }
  network(): NetworkEntry[] { return [...this.networkEntries]; }

  async storage() {
    return this.page.evaluate(() => ({
      localStorageCount: localStorage.length,
      sessionStorageCount: sessionStorage.length,
    }));
  }

  async performance() {
    return this.page.evaluate(() => {
      const [navigation] = performance.getEntriesByType('navigation');
      const timing = navigation as PerformanceNavigationTiming | undefined;
      return {
        domContentLoadedMs: Math.round(timing?.domContentLoadedEventEnd ?? 0),
        loadMs: Math.round(timing?.loadEventEnd ?? 0),
        responseMs: Math.round(timing?.responseEnd ?? 0),
        resourceCount: performance.getEntriesByType('resource').length,
      };
    });
  }
}
