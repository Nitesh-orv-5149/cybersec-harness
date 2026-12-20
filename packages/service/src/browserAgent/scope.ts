import http from 'node:http';
import type { BrowserContext, LaunchOptions } from 'playwright';

export function scopedUrl(value: string, origin: string): URL {
  const url = new URL(value, origin);
  if (url.protocol !== 'http:' || url.origin !== origin || url.username || url.password) {
    throw Object.assign(new Error('navigation is outside the browser session origin'), { status: 403 });
  }
  return url;
}

const confinementPolicy = "frame-src 'none'; child-src 'none'; worker-src 'none'; object-src 'none'; connect-src 'self'; sandbox allow-scripts allow-same-origin allow-forms allow-modals";
export const SCOPE_BLOCKED_HEADER = 'x-workbench-browser-blocked';
const REDIRECTS = new Set([301, 302, 303, 307, 308]);

export async function applyBrowserScope(context: BrowserContext, origin: string) {
  await context.routeWebSocket('**/*', (socket) => socket.close({ code: 1008, reason: 'browser session blocks sockets' }));
  await context.route('**/*', async (route) => {
    try {
      scopedUrl(route.request().url(), origin);
      if (route.request().frame().parentFrame()) throw new Error('browser session blocks frames');
    } catch {
      await route.abort('blockedbyclient');
      return;
    }
    await route.continue();
  });
}

// Chromium may follow redirects without calling Playwright's route handler again.
// The proxy checks each outbound HTTP request before connecting to the managed app.
export async function startBrowserScope(target: string) {
  const url = new URL(target);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.href !== url.origin + '/') {
    throw new Error('invalid managed browser target');
  }
  const origin = url.origin;
  const server = http.createServer((request, response) => {
    let destination: URL;
    try {
      destination = scopedUrl(new URL(request.url!).href, origin);
    } catch {
      response.writeHead(403).end();
      return;
    }
    const headers: http.OutgoingHttpHeaders = { ...request.headers, host: url.host };
    delete headers['proxy-authorization'];
    delete headers['proxy-connection'];
    const upstream = http.request({
      hostname: url.hostname, port: url.port, method: request.method, headers,
      path: destination.pathname + destination.search,
    }, (incoming) => {
      if (REDIRECTS.has(incoming.statusCode!) && incoming.headers.location) {
        try {
          scopedUrl(new URL(incoming.headers.location, destination).href, origin);
        } catch {
          response.writeHead(403, {
            [SCOPE_BLOCKED_HEADER]: '1', 'Content-Type': 'text/plain', 'Cache-Control': 'no-store',
          }).end('Navigation blocked by browser session scope.');
          incoming.resume();
          return;
        }
      }
      delete incoming.headers[SCOPE_BLOCKED_HEADER];
      const policy = incoming.headers['content-security-policy'];
      incoming.headers['content-security-policy'] = [policy, confinementPolicy].filter(Boolean).join(', ');
      response.writeHead(incoming.statusCode ?? 502, incoming.headers);
      incoming.on('error', () => response.destroy());
      incoming.pipe(response);
    });
    upstream.on('error', () => {
      if (response.headersSent) response.destroy();
      else response.writeHead(502).end();
    });
    response.on('close', () => upstream.destroy());
    request.pipe(upstream);
  });
  server.on('connect', (_request, socket) => socket.destroy());
  server.on('upgrade', (_request, socket) => socket.destroy());
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address() as { port: number };
  const launchOptions: LaunchOptions = {
    proxy: { server: `http://127.0.0.1:${address.port}`, bypass: '<-loopback>' },
    args: [
      '--disable-quic',
      '--dns-prefetch-disable',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    ],
  };
  return {
    origin,
    launchOptions,
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    }),
  };
}
