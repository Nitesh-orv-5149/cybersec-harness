import { describe, expect, it } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { AgentTurn, groupTurns } from '../src/views/AgentView';

type Event = Parameters<typeof groupTurns>[0][number];
const at = '2026-12-17T12:00:00Z';
const event = (id: string, title: string, type: Event['type'], data: Event['data'] = {}, tool?: string): Event =>
  ({ _id: id, at, type, title, tool, data });
const verify = (id: string, runId: string, stage: string, title: string, data: Event['data'] = {}) => event(
  id, title, stage === 'start' ? 'change' : 'tool_result', { runId, stage, ...data }, 'browser_verify',
);

describe('browser verification transcript', () => {
  it('keeps interleaved runs separate and renders handoffs, approvals, and safe evidence', () => {
    const turns = groupTurns([
      event('change-a', 'Ordinary source change', 'change'),
      verify('start-a', 'a', 'start', 'First verification'),
      verify('handoff-a', 'a', 'handoff', 'Check home page', { from: 'orchestrator', to: 'browser_agent', status: 'run' }),
      verify('start-b', 'b', 'start', 'Second verification'),
      verify('approval-a', 'a', 'approval', 'Additional check approved', { from: 'orchestrator', to: 'browser_agent', status: 'ok' }),
      event('call-a', 'Ordinary tool result', 'tool_result', {}, 'ordinary_tool'),
      verify('result-a', 'a', 'result', 'Home page loaded', {
        from: 'browser_agent', to: 'orchestrator', status: 'ok',
        checks: { page_visible: true },
        screenshot: 'browser-agent/session-a/first.png',
        network: [{ method: 'GET', path: '/checkout?ignore-query', status: 200, body: 'ignore-body' }],
        console: [{ level: 'info', message: 'ignore-message' }, { level: 'pageerror' }],
      }),
      verify('result-b', 'b', 'result', 'Second check failed', {
        from: 'browser_agent', to: 'orchestrator', status: 'failed',
        screenshot: '../invalid-image.png',
      }),
    ]);
    const [ordinary, first, second] = turns.map((turn) => renderToStaticMarkup(<AgentTurn turn={turn} projectId="project" />));
    expect(turns).toHaveLength(3);
    expect(ordinary).toContain('Ordinary tool result');
    expect(first).toContain('Orchestrator → Browser agent');
    expect(first).toContain('Browser agent → Orchestrator');
    expect(first).toContain('Approval decision');
    expect(first).toContain('>Approved<');
    expect(first).toContain('page visible · passed');
    expect(first).toContain('GET /checkout · 200');
    expect(first).toContain('Console levels · info, pageerror');
    expect(first).toContain('href="/api/projects/project/artifacts/browser-agent/session-a/first.png"');
    expect(first).not.toContain('ignore-');
    expect(first).not.toContain('Second check failed');
    expect(second).toContain('Second check failed');
    expect(second).not.toContain('Open screenshot');
  });
});
