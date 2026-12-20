import http from 'node:http';
import { describe, expect, it } from 'vitest';
import { browserAvailable, launchBrowser } from '../services/backend/tools/browser/playwright/scenario.js';
import { applyBrowserScope, scopedUrl, startBrowserScope } from '../services/backend/tools/browser/playwright/scope.js';

const executablePath = process.env.WORKBENCH_TEST_CHROMIUM;

async function serve(listener: http.RequestListener, onUpgrade?: () => void) {
  const server = http.createServer(listener);
  server.on('upgrade', (_request, socket) => { onUpgrade?.(); socket.destroy(); });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as { port: number };
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    }),
  };
}

describe('browser agent origin confinement', () => {
  it('allows only the exact managed HTTP origin', () => {
    const origin = 'http://127.0.0.1:3060';
    expect(scopedUrl('/cart', origin).href).toBe(`${origin}/cart`);
    for (const url of ['//127.0.0.1:3061', 'http://localhost:3060', 'https://127.0.0.1:3060', 'http://staff@127.0.0.1:3060', 'blob:' + origin + '/id']) {
      expect(() => scopedUrl(url, origin)).toThrow('outside');
    }
  });

  it.skipIf(!executablePath && !browserAvailable().ok)('blocks redirect hops, frames, popups, service workers, and sockets', async () => {
    let foreignRequests = 0;
    const foreign = await serve((_request, response) => {
      foreignRequests++;
      response.end('foreign');
    });
    let frameRequests = 0;
    let workerRequests = 0;
    let redirectHops = 0;
    let upgrades = 0;
    const app = await serve((request, response) => {
      if (request.url === '/redirect') {
        redirectHops++;
        response.writeHead(302, { Location: '/redirect-again' }).end();
      } else if (request.url === '/redirect-again') {
        redirectHops++;
        response.writeHead(302, { Location: foreign.origin }).end();
      } else if (request.url === '/frame') {
        frameRequests++;
        response.end('frame');
      } else if (request.url === '/worker.js') {
        workerRequests++;
        response.writeHead(200, { 'Content-Type': 'application/javascript' }).end('');
      } else {
        response.writeHead(200, { 'Content-Type': 'text/html' }).end(`<h1>Cart</h1>
          <iframe src="/frame"></iframe><script>new WebSocket('ws://' + location.host + '/');</script>`);
      }
    }, () => { upgrades++; });
    const scope = await startBrowserScope(app.origin);
    try {
      const browser = await launchBrowser({ ...scope.launchOptions, executablePath });
      try {
        const context = await browser.newContext({ serviceWorkers: 'block' });
        await applyBrowserScope(context, scope.origin);
        const page = await context.newPage();
        await page.goto(app.origin);
        expect(await page.getByRole('heading').textContent()).toBe('Cart');
        expect(await page.evaluate(() => window.open('/popup') === null)).toBe(true);
        expect(await page.evaluate(async () => {
          await navigator.serviceWorker.register('/worker.js').catch(() => {});
          return (await navigator.serviceWorker.getRegistrations()).length;
        })).toBe(0);
        expect((await page.goto(`${app.origin}/redirect`))?.status()).toBe(403);
        expect(redirectHops).toBe(2);
        expect(foreignRequests).toBe(0);
        expect(frameRequests).toBe(0);
        expect(workerRequests).toBe(0);
        expect(upgrades).toBe(0);
      } finally {
        await browser.close();
      }
    } finally {
      await Promise.all([scope.close(), app.close(), foreign.close()]);
    }
  }, 20_000);
});
