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

interface TargetProject {
  id: string;
  name: string;
  origin: string;
  sessionCount: number;
  findingCount: number;
}

const severityOrder = ['critical', 'high', 'medium', 'low', 'info'];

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
  if (/^Investigation ended\b/i.test(event.title)) return 'Run summary';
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
  classification?: string;
  category?: string;
  tool?: string;
  endpoint?: string;
  evidence?: Record<string, unknown>;
}

interface AgentStatus {
  running: boolean;
  runId: string | null;
  scope: string | null;
  startedAt: string | null;
  lastError: string | null;
}

interface SavedRun {
  _id: string;
  goal: string;
  targetOrigin?: string;
  status: 'running' | 'completed' | 'failed' | 'cancelled';
  startedAt: string;
  summary?: string;
  error?: string;
  errorCount: number;
  eventCount: number;
}

interface RunTrace {
  run: SavedRun;
  events: { _id: string; tool?: string; type: string; status: string; outputSummary?: string; input?: { scanRunId?: string } }[];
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

function usePoll<T>(url: string | null, revision = 0) {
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
  }, [url, revision]);
  return result?.url === url ? result : undefined;
}

function RunHistory({ agentBase, activeId, initialRunId, filter }: { filter: string; agentBase: string; activeId?: string | null; initialRunId?: string }) {
  const [selectedId, setSelectedId] = useState(initialRunId);
  const [page, setPage] = useState(0);
  const [revision, setRevision] = useState(0);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState('');
  const history = usePoll<SavedRun[]>(`${agentBase}/runs?page=${page}${filter}`, revision);
  const traceUrl = selectedId ? `${agentBase}/runs/${encodeURIComponent(selectedId)}` : null;
  const trace = usePoll<RunTrace>(traceUrl);
  const detail = trace?.data;

  async function deleteRun(item: SavedRun) {
    if (deleting || item._id === activeId || item.status === 'running') return;
    if (!window.confirm(`Delete this saved run and its trace?\n\n${item.goal}`)) return;
    setDeleting(true);
    setError('');
    try {
      await request(`${agentBase}/runs/${encodeURIComponent(item._id)}`, { method: 'DELETE' });
      if (selectedId === item._id) setSelectedId(undefined);
      setRevision((current) => current + 1);
    } catch (failure) {
      setError((failure as Error).message);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="history-content">
      {error && <p className="action-error" role="alert">{error}</p>}
      {history?.data?.length ? (
        <ul className="run-history-list">
          {history.data.map((item) => (
            <li key={item._id}>
              <button className="run-history-entry" type="button" aria-pressed={selectedId === item._id}
                disabled={deleting} onClick={() => setSelectedId(item._id)}>
                <strong>{item.goal}</strong>
                <span>{new Date(item.startedAt).toLocaleString()} · {item.status}{item.targetOrigin && ` · ${item.targetOrigin}`}</span>
              </button>
              <button type="button" className="history-action delete-run" aria-label={`Delete ${item.goal}, ${new Date(item.startedAt).toLocaleString()}`}
                disabled={deleting || item.status === 'running' || item._id === activeId} onClick={() => void deleteRun(item)}>Delete</button>
            </li>
          ))}
        </ul>
      ) : <p className="history-note">{history?.error ?? (history ? 'No saved runs on this page.' : 'Loading saved runs…')}</p>}
      {(page > 0 || history?.data?.length === 50) && (
        <nav className="history-actions" aria-label="Run history pages">
          <button className="history-action" type="button" disabled={!page || deleting} onClick={() => setPage(page - 1)}>Newer</button>
          <button className="history-action" type="button" disabled={history?.data?.length !== 50 || deleting} onClick={() => setPage(page + 1)}>Older</button>
        </nav>
      )}
      {traceUrl && (
        <section className="run-trace" aria-label="Selected run">
          {detail ? (
            <>
              <h3>{detail.run.goal}</h3>
              <p className="history-note">{detail.run._id} · {detail.run.status}</p>
              {detail.run.summary && <p>{detail.run.summary}</p>}
              {detail.run.error && <p className="action-error">{detail.run.error}</p>}
              {detail.run.errorCount > 0 && <p className="history-note">{detail.run.errorCount} recorded error(s)</p>}
              {detail.events.length ? (
                <ol className="steps">
                  {detail.events.map((step) => (
                    <li className="step" key={step._id}>
                      <strong>{step.tool ?? step.type} · {step.status}</strong>
                      {step.outputSummary && <p>{step.outputSummary}</p>}
                      {step.input?.scanRunId && <p>Scan run {step.input.scanRunId}</p>}
                    </li>
                  ))}
                </ol>
              ) : <p className="history-note">No saved trace events.</p>}
              {detail.run.eventCount > detail.events.length && <p className="history-note">Some events are missing from this view.</p>}
            </>
          ) : <p className="history-note">{trace?.error ?? 'Loading run trace…'}</p>}
        </section>
      )}
    </div>
  );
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

  const [findingsOpen, setFindingsOpen] = useState(() => window.matchMedia('(min-width: 800px)').matches);
  const [localUrl, setLocalUrl] = useState('');
  const [connected, setConnected] = useState<TargetProject>();
  const [localError, setLocalError] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [projectId, setProjectId] = useState(() => new URLSearchParams(location.search).get('project'));
  const [historyOpen, setHistoryOpen] = useState(false);
  const [lastRun, setLastRun] = useState<{ base: string; id: string }>();
  const [selectedSession, setSelectedSession] = useState<{ url: string; id: string }>();
  const [sessionRevision, setSessionRevision] = useState(0);
  const [deletingSession, setDeletingSession] = useState(false);
  const [scope, setScope] = useState('');
  const [pending, setPending] = useState<'approve' | 'run' | 'cancel' | null>(null);
  const [actionError, setActionError] = useState('');

  const health = usePoll<{ mongo: { available: boolean } }>('/api/health');
  const projects = usePoll<Project[]>('/api/projects');

  const savedTargets = usePoll<TargetProject[]>('/api/agent/projects', sessionRevision);
  const targets = savedTargets?.data?.map((item) => ({ ...item, id: item.origin })) ?? [];
  const targetProjects = connected && !targets.some((item) => item.id === connected.id) ? [connected, ...targets] : targets;
  const activeProjectId = projectId ?? targetProjects[0]?.id ?? projects?.data?.[0]?.id;
  const project = projects?.data?.find(({ id }) => id === activeProjectId);
  const target = targetProjects.find(({ id }) => id === activeProjectId);
  const path = project ? `/api/projects/${encodeURIComponent(project.id)}` : null;
  const agentBase = path ? `${path}/agent` : '/api/agent';
  const targetQuery = target ? new URLSearchParams({ targetUrl: target.origin }).toString() : '';
  const sessionBase = project || targetQuery ? `${agentBase}/sessions` : null;
  const sessionQuery = targetQuery ? `?${targetQuery}` : '';
  const sessionUrl = sessionBase ? sessionBase + sessionQuery : null;
  const sessionId = selectedSession?.url === sessionUrl ? selectedSession.id : undefined;
  const savedSessions = usePoll<{ _id: string; title: string; running: boolean; runCount: number; updatedAt: string }[]>(sessionUrl, sessionRevision);
  const agentStatus = usePoll<AgentStatus>(`${agentBase}/find-issues/status`);
  const activity = usePoll<Activity[]>(`${agentBase}/events?limit=50`);
  const findings = usePoll<Finding[]>(path ? `${path}/findings?status=open` : (targetQuery ? `/api/agent/findings?${targetQuery}${sessionId ? '&sessionId=' + encodeURIComponent(sessionId) : ''}` : null));

  const config = project?.config;
  const isRunning = !!agentStatus?.data?.running || pending === 'run';
  const storeAvailable = project ? project.store.available : health?.data?.mongo.available;
  const canRun = (project || target) && storeAvailable && scope.trim().length > 0 && !isRunning && !connecting && !deletingSession;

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
      const run = await request<{ runId: string; sessionId: string }>(`${agentBase}/find-issues`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          scope: scope.trim(),
          sessionId,
          ...(target ? { targetUrl: target.origin } : {}),
        }),
      });
      if (sessionUrl) setSelectedSession({ url: sessionUrl, id: run.sessionId });
      setSessionRevision((revision) => revision + 1);
      setLastRun({ base: sessionUrl ?? agentBase, id: run.runId });
      setHistoryOpen(false);
    } catch (error) {
      setActionError((error as Error).message);
    } finally {
      setPending(null);
    }
  }

  async function deleteSession(id: string) {
    if (!sessionBase || !window.confirm('Delete this session and its saved runs and traces?')) return;
    setDeletingSession(true);
    setActionError('');
    try {
      await request(`${sessionBase}/${encodeURIComponent(id)}${sessionQuery}`, { method: 'DELETE' });
      setSessionRevision((revision) => revision + 1);
    } catch (error) {
      setActionError((error as Error).message);
    } finally {
      setDeletingSession(false);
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
    try {
      const app = await request<{ name: string; origin: string; warning?: string }>('/api/local-target', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url: localUrl }),
      });
      const id = app.origin;
      setConnected({ ...app, id, sessionCount: 0, findingCount: 0 });
      selectProject(id);
      setSessionRevision((revision) => revision + 1);
      setLocalError(app.warning ?? '');
    } catch (error) {
      setLocalError((error as Error).message);
    } finally {
      setConnecting(false);
    }
  }

  const displayError = actionError || agentStatus?.data?.lastError
    || (storeAvailable === false ? 'MongoDB is unavailable. Connect it to start a saved run.' : '');
  const activeRunId = agentStatus?.data?.runId;

  function selectProject(id: string) {
    setProjectId(id);
    setSelectedSession(undefined);
    setScope('');
    setLastRun(undefined);
    setActionError('');
    setHistoryOpen(false);
  }

  const projectRows = [
    ...(projects?.data ?? []).map((item) => ({ ...item, kind: 'Source folder', detail: item.root, counts: '' })),
    ...targetProjects.map((item) => ({
      ...item, kind: 'Local target', detail: item.origin.replace(/^http:\/\//, ''),
      name: item.name === 'Standalone local app' || item.name === item.origin ? item.origin.replace(/^http:\/\//, '') : item.name,
      counts: `${item.sessionCount} sessions / ${item.findingCount} findings`,
    })),
  ];

  return (
    <>
      <nav className="project-rail" aria-label="Projects and sessions">
        <h2>Projects &amp; Sessions</h2>
          <form className="connection" onSubmit={connect}>
            <label htmlFor="local-url">Connect a local app</label>
            <div className="connection-row">
              <input id="local-url" className="connection-slot" type="url" placeholder="http://localhost:3000"
                value={localUrl} required disabled={connecting || isRunning} onChange={(event) => {
                  setLocalUrl(event.target.value);
                  setLocalError('');
                }} />
              <button className="connection-slot" type="submit" disabled={connecting || isRunning}>{connecting ? 'Connecting…' : 'Connect'}</button>
            </div>
            {localError && <p className="action-error" role="alert">{localError}</p>}
          </form>
        {savedTargets?.error && <p className="action-error" role="status">{savedTargets.error}</p>}
        <h3>Projects</h3>
        {projectRows.map((item) => (
          <section key={item.id}>
            <button className="project-entry" type="button" aria-pressed={item.id === activeProjectId}
              disabled={isRunning || connecting || deletingSession} onClick={() => selectProject(item.id)}>
              <strong>{item.name}</strong>
              <span>{item.kind} / {item.detail}</span>
              {item.counts && <span>{item.counts}</span>}
            </button>
            {item.id === activeProjectId && sessionUrl && (
              <div className="project-sessions">
                <div className="session-heading">
                  <h3>Sessions</h3>
                  <button className="history-action new-session" type="button" disabled={isRunning || deletingSession}
                    onClick={() => selectProject(item.id)}>+ New session</button>
                </div>
                <button className="history-action" type="button" onClick={() => {
                  setSelectedSession(undefined);
                  setLastRun(undefined);
                  setHistoryOpen(true);
                }} disabled={pending === 'run' || deletingSession}>All run history</button>
                {savedSessions?.data?.map((session) => (
                  <div className="session-entry" key={session._id}>
                    <button className="project-entry" type="button" aria-pressed={sessionId === session._id}
                      disabled={pending === 'run' || deletingSession} onClick={() => {
                        setSelectedSession({ url: sessionUrl, id: session._id });
                        setLastRun(undefined);
                        setHistoryOpen(true);
                      }}>
                      <strong>{session.title}</strong>
                      <span>{session.runCount} runs / {new Date(session.updatedAt).toLocaleString()}</span>
                    </button>
                    {!session.running && sessionId !== session._id && (
                      <button className="history-action" type="button" aria-label={`Delete session ${session.title}`}
                        disabled={isRunning || deletingSession} onClick={() => void deleteSession(session._id)}>Delete</button>
                    )}
                  </div>
                ))}
                {savedSessions?.error && <p className="action-error" role="status">{savedSessions.error}</p>}
              </div>
            )}
          </section>
        ))}
      </nav>
      <main className="workspace">
        <div className="workspace-heading">
          <h1>{project?.name ?? projectRows.find((item) => item.id === activeProjectId)?.name ?? 'Agent workspace'}</h1>

        </div>

        <div className="run-layout">
          <section className="panel activity-panel" aria-labelledby="activity-title">
            <div className="panel-heading">
              <h2 id="activity-title">{historyOpen ? 'Run history' : 'Run activity'}</h2>
              <button className="history-action" type="button" aria-pressed={historyOpen} onClick={() => setHistoryOpen((open) => !open)}>
                {historyOpen ? 'Live activity' : 'Run history'}
              </button>
            </div>
            <div className="activity-scroll" tabIndex={0} role="region" aria-labelledby="activity-title">
            {historyOpen ? (
              <RunHistory key={JSON.stringify([agentBase, sessionUrl, sessionId])} agentBase={agentBase} activeId={activeRunId}
                filter={(targetQuery ? '&' + targetQuery : '') + (sessionId ? '&sessionId=' + encodeURIComponent(sessionId) : '')}
                initialRunId={lastRun?.base === (sessionUrl ?? agentBase) ? lastRun?.id : undefined} />
            ) : <>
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
            ) : <p className="findings-pending">{activity?.error ?? (activity ? 'No recorded activity yet.' : 'Loading activity…')}</p>}
            </>}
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
            {[...findings.data].sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity)).map((finding) => (
              <li key={finding._id} className="finding">
                <div>
                  <h3>{finding.title}</h3>
                  {finding.classification === 'unverified' && <p>Unverified · Review required</p>}
                  {(finding.tool || finding.category) && <p>{finding.tool ?? finding.category}</p>}
                  {finding.endpoint && <p><code>{finding.endpoint}</code></p>}
                  {finding.explanation?.map((line, index) => <p key={index}>{line}</p>)}
                  {finding.evidence && Object.keys(finding.evidence).length > 0 && (
                    <details><summary>Evidence summary</summary><pre>{JSON.stringify(finding.evidence, null, 2)}</pre></details>
                  )}
                  {finding.suggestedNextStep && <p>{finding.suggestedNextStep}</p>}
                </div>
                <span className={`severity severity-${finding.severity}`}>{finding.severity}</span>
              </li>
            ))}
          </ul>
        ) : <p className="findings-pending">{findings?.error ?? ((project || target) ? (findings ? 'No saved findings for this selection.' : 'Loading findings…') : 'Select a project to view its findings.')}</p>}
        </div>
      </aside>
      </div>
    </>
  );
}
