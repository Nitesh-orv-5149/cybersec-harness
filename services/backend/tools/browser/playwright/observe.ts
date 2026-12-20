import type { ElementHandle, Page } from 'playwright';
import { browserText, PRIVATE_REGIONS, safeBrowserPath } from './telemetry.js';

interface BrowserElement {
  id: string;
  role: string;
  name: string;
  filled?: boolean;
  submits?: boolean;
  options?: { label: string; value: string }[];
}

interface PageData {
  title: string;
  elements: Omit<BrowserElement, 'id'>[];
  text: string;
}

export interface BrowserObservation {
  page: string;
  title: string;
  revision: number;
  elements: BrowserElement[];
  text: string;
}

function expired(): Error {
  return Object.assign(new Error('Element or option reference expired. Observe the page again.'), { status: 410 });
}

export class BrowserObserver {
  private revision = 0;
  private documentUrl = '';
  private elements = new Map<string, { handle: ElementHandle; options?: BrowserElement['options'] }>();

  constructor(private readonly page: Page, private readonly masks: string[] = []) {}

  async clear(): Promise<void> {
    const previous = [...this.elements.values()];
    this.elements.clear();
    this.revision++;
    await Promise.all(previous.map(({ handle }) => handle.dispose().catch(() => {})));
  }

  async resolve(id: string, revision: number, option?: string): Promise<ElementHandle> {
    const entry = this.elements.get(id);
    if (revision !== this.revision || this.page.url() !== this.documentUrl || !entry) {
      throw expired();
    }
    const { handle, options } = entry;
    const attached = await handle.evaluate((node) => node.isConnected).catch(() => false);
    if (!attached || !(await handle.isVisible().catch(() => false))) {
      throw expired();
    }
    if (option !== undefined) {
      const observed = options?.find(({ value }) => value === option);
      const current = await handle.evaluate((node, index) => {
        if (!(node instanceof HTMLSelectElement)) return null;
        const choice = node.options.item(index);
        return choice && !choice.disabled && !choice.closest('optgroup:disabled') ? choice.label : null;
      }, Number(option)).catch(() => null);
      if (!observed || current === null || browserText(current, 100) !== observed.label) {
        throw expired();
      }
    }
    return handle;
  }

  async observe(): Promise<BrowserObservation> {
    await this.clear();
    this.documentUrl = this.page.url();
    const masked = (await Promise.all(this.masks.map((mask) => this.page.locator(mask).elementHandles()))).flat();
    try {
      const snapshot = await this.page.evaluateHandle(({ masked, privateRegions }) => {
        const { compact, isMasked, isPrivate, visible } = {
          compact(text: string) { return text.replace(/\s+/g, ' ').trim().slice(0, 240); },
          isMasked(element: Element) { return masked.some((root) => root.contains(element)); },
          isPrivate(element: Element) {
            return element.closest(privateRegions) || element.querySelector(privateRegions) ||
              masked.some((root) => element.contains(root) || root.contains(element));
          },
          visible(element: Element) {
            const css = getComputedStyle(element);
            return Boolean(element.getClientRects().length) && css.visibility === 'visible';
          },
        };
        const elements = [];
        const nodes = [];
        for (const node of document.querySelectorAll<HTMLElement>(
          'a[href], button, input:not([type=hidden]), textarea, select, summary, [role], [contenteditable=true]',
        )) {
          if (!visible(node) || isMasked(node) || node.closest('[data-private], [data-sensitive]')) continue;
          const tag = node.localName;
          const type = tag === 'input' ? (node as HTMLInputElement).type : '';
          const role = node.getAttribute('role') || (
            tag === 'a' ? 'link' : tag === 'button' || tag === 'summary' ? 'button' :
              tag === 'select' ? 'combobox' :
              ['checkbox', 'radio', 'range', 'number'].includes(type) ? type :
                ['submit', 'reset', 'button', 'image'].includes(type) ? 'button' : 'textbox'
          );
          if (!['link', 'button', 'combobox', 'listbox', 'option', 'checkbox', 'radio', 'range', 'number',
            'textbox', 'searchbox', 'switch', 'tab', 'menuitem', 'slider', 'spinbutton'].includes(role)) continue;
          const labelledBy = node.getAttribute('aria-labelledby')?.split(/\s+/).map((id) => {
            const label = document.getElementById(id);
            return label && !isPrivate(label) ? label.innerText : '';
          }).join(' ');
          const labels = Array.from((node as HTMLInputElement).labels ?? []).map((label) =>
            isMasked(label) || masked.some((root) => label.contains(root)) ? '' : label.innerText).join(' ');
          const safeInnerText = !isPrivate(node) ? node.innerText : '';
          const name = compact(node.getAttribute('aria-label') || labelledBy?.trim() || labels.trim() ||
            node.getAttribute('placeholder') || node.getAttribute('title') || safeInnerText || role);
          const options = tag === 'select' ? Array.from((node as HTMLSelectElement).options)
            .filter((option) => !option.disabled && !option.closest('optgroup:disabled') && !isMasked(option))
            .slice(0, 20).map((option) => ({ label: compact(option.label), value: String(option.index) })) : undefined;
          nodes.push(node);
          const filled = (tag === 'input' && ['text', 'email', 'number', 'search', 'tel', 'url'].includes(type)) ||
            tag === 'textarea' ? Boolean((node as HTMLInputElement | HTMLTextAreaElement).value) : undefined;
          const submits = ((node instanceof HTMLButtonElement || node instanceof HTMLInputElement) &&
            node.type === 'submit' && !!node.form) || undefined;
          elements.push({ role, name, options, filled, submits });
          if (nodes.length === 45) break;
        }
        let text = '';
        if (document.body) {
          const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
          for (let i = 0; i < 750 && text.length < 2200; i++) {
            const node = walker.nextNode();
            if (!node) break;
            const parent = node.parentElement;
            if (parent && !parent.closest(`${privateRegions}, script, style, noscript, template`) &&
              visible(parent) && !isMasked(parent)) text += ` ${compact(node.textContent ?? '')}`;
          }
        }
        return { nodes, data: { title: document.title, elements, text } };
      }, { masked, privateRegions: PRIVATE_REGIONS });
      try {
        const data = await snapshot.getProperty('data');
        const nodes = await snapshot.getProperty('nodes');
        try {
          const values: PageData = await data.jsonValue();
          const refs = await nodes.getProperties();
          const elements = values.elements.map(({ role, name, options, filled, submits }, i) => {
            const id = `e${i + 1}`;
            const handle = refs.get(String(i))?.asElement();
            const safeOptions = options?.map((option) => ({ label: browserText(option.label, 100), value: option.value }));
            if (handle) this.elements.set(id, { handle, options: safeOptions });
            return {
              id, role, name: browserText(name, 100),
              options: safeOptions, filled, submits,
            };
          });
          return {
            page: safeBrowserPath(this.documentUrl), title: browserText(values.title, 100),
            revision: this.revision, elements, text: browserText(values.text, 1800),
          };
        } finally {
          await Promise.all([data.dispose(), nodes.dispose()]);
        }
      } finally {
        await snapshot.dispose();
      }
    } finally {
      await Promise.all(masked.map((handle) => handle.dispose()));
    }
  }
}
