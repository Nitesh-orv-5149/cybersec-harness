import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { PNG } from 'pngjs';
import { describe, expect, it } from 'vitest';
import { BrowserActionSchema, executeBrowserAction } from '../services/backend/tools/browser/playwright/actions.js';
import { BrowserObserver } from '../services/backend/tools/browser/playwright/observe.js';
import { BrowserTelemetry, safeBrowserPath } from '../services/backend/tools/browser/playwright/telemetry.js';

const executablePath = process.env.WORKBENCH_TEST_CHROMIUM;

describe('browser task actions', () => {
  it('requires observed references and bounded action payloads', () => {
    expect(BrowserActionSchema.safeParse({ action: 'browser_click', element: 'e2', revision: 3 }).success).toBe(true);
    for (const action of [
      { action: 'browser_click', element: 'button', revision: 1 },
      { action: 'browser_click', element: 'e1', revision: 1, selector: 'button' },
      { action: 'browser_navigate', path: '//other.example' },
      { action: 'browser_wait', ms: 5000 },
      { action: 'browser_press', element: 'e1', revision: 1, value: 'Control+a' },
      { action: 'browser_screenshot', path: '../output.png' },
    ]) expect(BrowserActionSchema.safeParse(action).success).toBe(false);
    expect(safeBrowserPath('http://fixture.test/account/0123456789012345?q=private#private')).toBe('/account/[redacted]');
  });

  it.skipIf(!existsSync(executablePath ?? chromium.executablePath()))(
    'uses fresh references, captures masked screenshots and keeps telemetry free of fixture secrets', async () => {
      const browser = await chromium.launch({ executablePath });
      const dir = await mkdtemp(join(tmpdir(), 'wb-browser-action-'));
      try {
        const page = await browser.newPage();
        const origin = 'http://fixture.test';
        await page.route(`${origin}/**`, (route) => route.fulfill({
          contentType: 'text/html',
          body: `<!doctype html><title>Preferences</title>
             <label>Name <input value="HiddenInputValue"></label>
             <select aria-label="Theme">
               <option disabled>Pick one</option><option value="HiddenOptionValue">Dark</option>
             </select>
             <button onclick="this.outerHTML='<button>Done</button>'">Save</button>
             <form onsubmit="event.preventDefault(); setTimeout(() => document.getElementById('status').textContent = 'Applied', 50)">
               <button type="submit">Apply</button>
               <p id="status" role="status"></p>
             </form>
             <div class="mask">HiddenMaskedText</div>
             <script>
               localStorage.setItem('HiddenStorageKey', 'HiddenStorageValue');
               console.warn('token: HiddenLogValue');
               console.info('Preferences ready');
             </script>`,
        }));
        const observation = new BrowserObserver(page, ['.mask']);
        const telemetry = new BrowserTelemetry(page, origin);
        await page.goto(`${origin}/?token=HiddenQueryValue`);
        const screenshotPath = join(dir, 'view.png');
        const options = {
          page, observation, telemetry, masks: ['.mask'], screenshotPath, artifactPath: 'view.png',
          navigate: async () => {}, back: async () => {},
        };
        const view = await observation.observe();
        const name = view.elements.find((entry) => entry.name === 'Name')!;
        const theme = view.elements.find((entry) => entry.name === 'Theme')!;
        const save = view.elements.find((entry) => entry.name === 'Save')!;
        expect(view.title).toBe('Preferences');
        expect(view.page).toBe('/');
        expect(theme.options).toEqual([{ label: 'Dark', value: '1' }]);
        const revision = view.revision;
        await executeBrowserAction({ action: 'browser_fill', element: name.id, revision, value: 'Cameron' }, options);
        await executeBrowserAction({ action: 'browser_select', element: theme.id, revision, value: '1' }, options);
        await executeBrowserAction({ action: 'browser_click', element: save.id, revision }, options);
        await expect(observation.resolve(save.id, revision)).rejects.toThrow('expired');
        const next = await observation.observe();
        expect(next.elements.some((entry) => entry.name === 'Done')).toBe(true);
        await expect(observation.resolve(name.id, revision)).rejects.toThrow('expired');
        const apply = next.elements.find((entry) => entry.name === 'Apply')!;
        await executeBrowserAction({ action: 'browser_click', element: apply.id, revision: next.revision }, options);
        expect((await observation.observe()).text).toContain('Applied');
        expect(await executeBrowserAction({ action: 'browser_screenshot' }, options)).toEqual({ screenshot: 'view.png' });
        const screenshot = PNG.sync.read(await readFile(screenshotPath));
        const box = (await page.locator('.mask').boundingBox())!;
        const pixel = 4 * (Math.floor(box.y + 2) * screenshot.width + Math.floor(box.x + 2));
        expect([...screenshot.data.subarray(pixel, pixel + 4)]).toEqual([255, 0, 255, 255]);
        expect(telemetry.console()).toContainEqual(expect.objectContaining({ level: 'warning', text: '[redacted sensitive message]' }));
        expect(telemetry.console()).toContainEqual(expect.objectContaining({ level: 'info', text: 'Preferences ready' }));
        expect(telemetry.network()).toContainEqual({ method: 'GET', path: '/', type: 'document', status: 200 });
        expect(await telemetry.storage()).toEqual({ localStorageCount: 1, sessionStorageCount: 0 });
        expect(await telemetry.performance()).toEqual(expect.objectContaining({ responseMs: expect.any(Number) }));
        expect(JSON.stringify([view, telemetry.console(), telemetry.network(), await telemetry.storage()])).not.toContain('Hidden');
      } finally {
        await browser.close();
        await rm(dir, { recursive: true, force: true });
      }
    },
  );
});
