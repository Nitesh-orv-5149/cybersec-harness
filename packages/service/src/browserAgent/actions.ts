import type { Page } from 'playwright';
import { z } from 'zod';
import type { BrowserObserver } from './observe.js';
import { PRIVATE_REGIONS, type BrowserTelemetry } from './telemetry.js';

const element = { element: z.string().regex(/^e[1-9]\d?$/), revision: z.number().int().positive() };
const LIVE_STATUS = '[role="status"], [role="alert"], [aria-live]:not([aria-live="off"])';
export const BrowserActionSchema = z.discriminatedUnion('action', [
  z.object({ action: z.literal('browser_observe') }).strict(),
  z.object({ action: z.literal('browser_click'), ...element }).strict(),
  z.object({ action: z.literal('browser_fill'), ...element, value: z.string().max(1000) }).strict(),
  z.object({ action: z.literal('browser_select'), ...element, value: z.string().regex(/^\d{1,5}$/) }).strict(),
  z.object({ action: z.literal('browser_press'), ...element, value: z.enum([
    'Enter', 'Escape', 'Tab', 'Space', 'ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight',
    'Home', 'End', 'PageDown', 'PageUp', 'Backspace', 'Delete',
  ]) }).strict(),
  z.object({ action: z.literal('browser_scroll'), delta: z.number().int().min(-2000).max(2000) }).strict(),
  z.object({ action: z.literal('browser_wait'), ms: z.number().int().min(0).max(2000) }).strict(),
  z.object({ action: z.literal('browser_navigate'), path: z.string().max(500).regex(/^\/(?!\/)[^\s\\]*$/) }).strict(),
  z.object({ action: z.literal('browser_back') }).strict(),
  z.object({ action: z.literal('browser_screenshot') }).strict(),
  z.object({ action: z.literal('browser_console') }).strict(),
  z.object({ action: z.literal('browser_network') }).strict(),
  z.object({ action: z.literal('browser_storage') }).strict(),
  z.object({ action: z.literal('browser_performance') }).strict(),
]);
export type BrowserAction = z.infer<typeof BrowserActionSchema>;

interface BrowserActionOptions {
  page: Page;
  observation: BrowserObserver;
  telemetry: BrowserTelemetry;
  masks: string[];
  screenshotPath: string;
  artifactPath: string;
  navigate: (path: string) => Promise<void>;
  back: () => Promise<void>;
}

export async function executeBrowserAction(action: BrowserAction, options: BrowserActionOptions): Promise<Record<string, unknown>> {
  const { page, observation, telemetry } = options;
  const timeout = 2500;
  switch (action.action) {
    case 'browser_click':
    case 'browser_fill':
    case 'browser_select':
    case 'browser_press': {
      const target = await observation.resolve(action.element, action.revision, action.action === 'browser_select' ? action.value : undefined);
      try {
        if (action.action === 'browser_click') {
          const submitsForm = await target.evaluate((node) => (
            (node instanceof HTMLButtonElement || node instanceof HTMLInputElement) && node.type === 'submit' && !!node.form
          ));
          const status = page.locator(LIVE_STATUS);
          const previous = submitsForm ? await status.allTextContents() : [];
          await target.click({ timeout });
          if (previous.length) {
            await page.waitForFunction(({ selector, text }) =>
              Array.from(document.querySelectorAll(selector), (node) => node.textContent).join('\n') !== text,
            { selector: LIVE_STATUS, text: previous.join('\n') }, { timeout: 900 })
              .then((result) => result.dispose()).catch(() => {});
          }
        }
        if (action.action === 'browser_fill') await target.fill(action.value, { timeout });
        if (action.action === 'browser_select') await target.selectOption({ index: Number(action.value) }, { timeout });
        if (action.action === 'browser_press') await target.press(action.value, { timeout });
      } catch {
        throw new Error('The page could not perform that action on the selected element.');
      }
      break;
    }
    case 'browser_navigate': await options.navigate(action.path); break;
    case 'browser_back': await options.back(); break;
    case 'browser_scroll': await page.evaluate((delta) => window.scrollBy(0, delta), action.delta); break;
    case 'browser_wait': await page.waitForTimeout(action.ms); break;
    case 'browser_screenshot':
      await page.screenshot({
        path: options.screenshotPath, timeout, animations: 'disabled', caret: 'hide',
        mask: [PRIVATE_REGIONS, ...options.masks].map((selector) => page.locator(selector)),
      });
      return { screenshot: options.artifactPath };
    case 'browser_console': return { console: telemetry.console() };
    case 'browser_network': return { network: telemetry.network() };
    case 'browser_storage': return { storage: await telemetry.storage() };
    case 'browser_performance': return { performance: await telemetry.performance() };
  }
  return {};
}
