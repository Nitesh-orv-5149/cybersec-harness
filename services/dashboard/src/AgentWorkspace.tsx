import { useEffect, useRef, useState, type FormEvent } from 'react';

interface Project {
  id: string;
  name: string;
  root: string;
  config: {
    runApproved: boolean;
    runHash: string | null;
    run: { build?: string; start: string } | null;
  };
  store: { available: boolean };
}

interface Activity {
  _id: string;
  type: string;
  title: string;
  detail?: string;
  severity?: string;
  tool?: string;
  endpoint?: string;
}

function activityHeading(event: Activity) {
  if (event.tool) return event.tool;
  if (/^Starting\b/i.test(event.title)) return 'Starting investigation';
  if (/^Identified\b/i.test(event.title)) return 'Endpoint discovery';
  if (/^Completed\b/i.test(event.title)) return 'Investigation complete';
  if (event.type === 'decision') return 'Tool selection';
  if (event.type === 'scan') return 'Scan progress';
  if (event.type === 'error') return 'Run error';
  return 'Run update';
}

interface Finding {
  _id: string;
  title: string;
  explanation: string[];
  suggestedNextStep?: string;
  severity: string;
}

interface AgentStatus {
  running: boolean;
  scope: string | null;
  startedAt: string | null;
  lastError: string | null;
}

interface Poll<T> { url: string; data?: T; error?: string }

async function request<T>(url: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(url, { cache: 'no-store', ...options }).catch(() => {
    throw new Error('No response from the local dashboard API.');
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error(data?.error ?? `Dashboard API request failed (HTTP ${response.status}).`);
  if (data === null) throw new Error('The dashboard API returned an unexpected response.');
  return data as T;
}

function usePoll<T>(url: string | null) {
  const [result, setResult] = useState<Poll<T>>();
  useEffect(() => {
    if (!url) return;
    const endpoint = url;
    const controller = new AbortController();
    let timer: number;
    async function refresh() {
      try {
        const data = await request<T>(endpoint, { signal: controller.signal });
        if (!controller.signal.aborted) setResult({ url: endpoint, data });
      } catch (error) {
        if (!controller.signal.aborted) setResult({ url: endpoint, error: (error as Error).message });
      } finally {
        if (!controller.signal.aborted) timer = window.setTimeout(refresh, 1500);
      }
    }
    void refresh();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [url]);
  return result?.url === url ? result : undefined;
}

export function AgentWorkspace() {
  const composerRef = useRef<HTMLFormElement>(null);
  useEffect(() => {
    const composer = composerRef.current;
    const workspace = composer?.parentElement;
    if (!composer || !workspace) return;
    const observer = new ResizeObserver(() => {
      workspace.style.setProperty('--composer-height', `${composer.offsetHeight}px`);
    });
    observer.observe(composer);
    return () => observer.disconnect();
  }, []);

  const [findingsOpen, setFindingsOpen] = useState(true);
  const [localUrl, setLocalUrl] = useState('');
  const [localName, setLocalName] = useState('');
  const [localError, setLocalError] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [projectId, setProjectId] = useState(() => new URLSearchParams(location.search).get('project') ?? '');
  const [scope, setScope] = useState('');
  const [pending, setPending] = useState<'approve' | 'run' | 'cancel' | null>(null);
  const [actionError, setActionError] = useState('');

  const health = usePoll<{ ok: boolean }>('/api/health');
  const projects = usePoll<Project[]>('/api/projects');
  useEffect(() => {
    if (!projectId && projects?.data?.length) {
      setProjectId(projects.data[0].id);
    }
  }, [projectId, projects?.data]);

  const project = projects?.data?.find(({ id }) => id === projectId);
  const path = project ? `/api/projects/${encodeURIComponent(project.id)}` : null;
  const agentBase = path ? `${path}/agent` : (localName ? '/api/agent' : null);
  const agentStatus = usePoll<AgentStatus>(agentBase && `${agentBase}/find-issues/status`);
  const activity = usePoll<Activity[]>(agentBase && `${agentBase}/events?limit=50`);
  const findings = usePoll<Finding[]>(path ? `${path}/findings?status=open` : (localName ? '/api/agent/findings' : null));

  const config = project?.config;
  const isRunning = !!agentStatus?.data?.running || pending === 'run';
  const hasTarget = (!!project && project.store.available) || !!localName;
  const canRun = hasTarget && scope.trim().length > 0 && !isRunning && !connecting;

  async function approveCommands() {
    if (!path || !config?.runHash || pending) return;
    setPending('approve');
    setActionError('');
    try {
      await request(`${path}/approve-run`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ hash: config.runHash }),
      });
    } catch (error) {
      setActionError((error as Error).message);
    } finally {
      setPending(null);
    }
  }

  async function findIssues(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!agentBase || !canRun) return;
    setPending('run');
    setActionError('');
    try {
      await request(`${agentBase}/find-issues`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          scope: scope.trim(),
          ...(localName && localUrl ? { targetUrl: localUrl.trim() } : {}),
        }),
      });
    } catch (error) {
      setActionError((error as Error).message);
    } finally {
      setPending(null);
    }
  }

  async function cancelRun() {
    if (!agentBase || pending) return;
    setPending('cancel');
    try {
      await request(`${agentBase}/find-issues/cancel`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    } catch (error) {
      setActionError((error as Error).message);
    } finally {
      setPending(null);
    }
  }

  async function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setConnecting(true);
    setLocalError('');
    setLocalName('');
    try {
      const app = await request<{ name: string }>('/api/local-target', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url: localUrl }),
      });
      setLocalName(app.name);
    } catch (error) {
      setLocalError((error as Error).message);
    } finally {
      setConnecting(false);
    }
  }

  const displayError = actionError || agentStatus?.data?.lastError || '';

  return (
    <>
      <main className="workspace">
        <div className="workspace-heading">
          <h1>Agent workspace</h1>
          <form className="connection" onSubmit={connect}>
            <label htmlFor="local-url">App connection</label>
            <div className="connection-row">
              <input id="local-url" className="connection-slot" type="url" placeholder="http://localhost:3000"
                value={localUrl} required disabled={connecting || isRunning} onChange={(event) => {
                  setLocalUrl(event.target.value);
                  setLocalName('');
                  setLocalError('');
                }} />
              <button className="connection-slot" type="submit" disabled={connecting || isRunning}>{connecting ? 'Connecting…' : 'Connect'}</button>
            </div>
            {localName && <p className="connection-status" role="status">{health?.error ? 'Last connected' : 'Connected'} · <strong>{localName}</strong></p>}
            {localError && <p className="action-error" role="alert">{localError}</p>}
          </form>
        </div>

        {!!projects?.data?.length && (
          <label className="connection project-selection">
            <span>Registered project</span>
            <select className="connection-slot" value={project?.id ?? ''} disabled={isRunning}
              onChange={(event) => { setProjectId(event.target.value); setActionError(''); }}>
              <option value="">{projects?.error ? 'Backend offline' : 'Select a registered app'}</option>
              {projects?.data?.map(({ id, name, root }) => (
                <option key={id} value={id} title={root}>{name}</option>
              ))}
            </select>
          </label>
        )}

        <div className="run-layout">
          <section className="panel activity-panel" aria-labelledby="activity-title">
            <div className="panel-heading">
              <h2 id="activity-title">Run activity</h2>
            </div>
            <div className="activity-scroll" tabIndex={0} role="region" aria-labelledby="activity-title">
            {isRunning && <p className="findings-pending current-step" role="status">CyberSec agent is investigating…</p>}
            {activity?.data?.length ? (
              <ol className="steps">
                {activity.data.map((event) => {
                  const prefix = `${event.tool}: `;
                  const observation = event.tool && event.title.startsWith(prefix)
                    ? event.title.slice(prefix.length) : event.title;
                  return (
                    <li key={event._id} className="step">
                      <div className="step-header">
                        <strong>{activityHeading(event)}</strong>
                        {event.severity && event.severity !== 'info' && (
                          <span className={`severity severity-${event.severity}`}>{event.severity}</span>
                        )}
                      </div>
                      <p>{observation}</p>
                      {event.detail && event.detail !== observation && <p>{event.detail}</p>}
                    </li>
                  );
                })}
              </ol>
            ) : <p className="findings-pending">{activity?.error ?? (project ? (activity ? 'No recorded activity yet. Enter a scope and click Find issues.' : 'Loading activity…') : 'Select a project to view its activity.')}</p>}
            </div>
          </section>
        </div>

        <form ref={composerRef} className="composer" onSubmit={findIssues}>
          <div className="prompt-field">
            <span className="prompt-mark" aria-hidden="true">›</span>
            <textarea
              id="scope-input"
              className="scope-input"
              aria-label="Security scope"
              placeholder='Enter what to investigate — e.g. "Scan all endpoints, dependencies, and secrets for vulnerabilities" or "Test /api/orders for auth bypass and SQLi"'
              value={scope}
              disabled={isRunning}
              onChange={(event) => setScope(event.target.value)}
            />
            <div className="composer-actions">
              {agentStatus?.data?.running && (
                <button type="button" className="cancel-button" disabled={pending === 'cancel'} onClick={() => void cancelRun()}>
                  {pending === 'cancel' ? 'Stopping…' : 'Stop'}
                </button>
              )}
              <button type="submit" className="run-button" disabled={!canRun}>
                <span aria-hidden="true">▷</span> {isRunning ? 'Finding issues…' : 'Find issues'}
              </button>
            </div>
          </div>
          {config?.run && !config.runApproved && (
            <div className="approval">
              <p>Approve the project’s run commands to also enable active API fuzzing (Schemathesis).</p>
              {config.run.build && <code>{config.run.build}</code>}
              <code>{config.run.start}</code>
              <button type="button" disabled={!!pending || !config.runHash} onClick={() => void approveCommands()}>
                Approve commands
              </button>
            </div>
          )}
          {displayError && <p className="action-error" role="alert">{displayError}</p>}
        </form>
      </main>
      <div className={`panel findings-dock${findingsOpen ? ' is-open' : ''}`}>
        <button type="button" className="findings-toggle" aria-controls="findings-sidebar"
          aria-expanded={findingsOpen} aria-label={findingsOpen ? 'Hide findings' : 'Show findings'}
          title={findingsOpen ? 'Hide findings' : 'Show findings'} onClick={() => setFindingsOpen((open) => !open)}>
          <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none"
            stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
            {findingsOpen ? <path d="m6 6 12 12M18 6 6 18" /> : <><rect x="3" y="4" width="18" height="16" rx="3" /><path d="M14 4v16m3-11h1m-1 4h1" /></>}
          </svg>
        </button>
      <aside id="findings-sidebar" className="findings-sidebar"
        aria-labelledby="findings-title" inert={!findingsOpen}>
        <div className="panel-heading">
          <h2 id="findings-title">Findings</h2>
        </div>
        <div className="findings-scroll">
        {findings?.data?.length ? (
          <ul className="findings-list">
            {findings.data.map((finding) => (
              <li key={finding._id} className="finding">
                <div>
                  <h3>{finding.title}</h3>
                  {finding.explanation?.[0] && <p>{finding.explanation[0]}</p>}
                  {finding.suggestedNextStep && <p>{finding.suggestedNextStep}</p>}
                </div>
                <span className={`severity severity-${finding.severity}`}>{finding.severity}</span>
              </li>
            ))}
          </ul>
        ) : <p className="findings-pending">{findings?.error ?? (project ? (findings ? 'No open findings.' : 'Loading findings…') : 'Select a project to view its findings.')}</p>}
        </div>
      </aside>
      </div>
    </>
  );
}
