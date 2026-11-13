import { FormEvent, ReactNode, useEffect, useState } from 'react';

export type PageKey = 'overview' | 'sessions' | 'evidence' | 'events' | 'analytics' | 'model' | 'organization' | 'policy';
export const PAGE_META: Record<PageKey, { title: string; subtitle: string; endpoint: string }> = {
  overview: { title: 'Overview', subtitle: 'Current session decision and observed context.', endpoint: '/api/dashboard' },
  sessions: { title: 'Sessions', subtitle: 'Authenticated sessions and their server-recorded state.', endpoint: '/api/sessions' },
  evidence: { title: 'Evidence & provenance', subtitle: 'How each live request signal was obtained and what it can support.', endpoint: '/api/evidence' },
  events: { title: 'Event timeline', subtitle: 'Audit records written by this application.', endpoint: '/api/events?limit=500' },
  analytics: { title: 'Analytics', subtitle: 'Aggregates calculated from persisted application events.', endpoint: '/api/analytics?days=30' },
  model: { title: 'Live ML model', subtitle: 'Research model output is visible in the console; the sensitive-action hold is narrowly gated and remains experimental.', endpoint: '/api/model/status' },
  organization: { title: 'Organization security', subtitle: 'Manage business units, members, and roles from one organization console.', endpoint: '/api/org/portfolio' },
  policy: { title: 'Risk policy', subtitle: 'Persistent decision thresholds and context-signal weights.', endpoint: '/api/policy' },
};

type EventRecord = { event_id: number; created_at: number; event_type: string; decision: string | null; score: number | null; detail: Record<string, unknown> };
type SessionRecord = { session_ref: string; created_at: number; last_seen: number; verified_at: number; status: string; current: boolean; last_decision: string | null; event_count: number; context: Record<string, string> };
type EvidenceRecord = { name: string; value: string | number | null; source: string; observed_at: number; freshness: string; validated: boolean; validation?: string; limitation?: string; age_seconds?: number; changed?: boolean; provenance_changed?: boolean };
type RouteRule = { method: string; path_prefix: string; sensitivity: string };
type Policy = { allow_below: number; step_up_below: number; weights: Record<string, number>; route_rules: RouteRule[]; updated_at?: number };
type PageProps = { page: PageKey; data: unknown; notice: string; onRefresh: () => void; onRevoke: (ref: string) => void; onSavePolicy: (policy: Policy) => void; onRequireMfa: () => void; busy: boolean };

const asRecord = (value: unknown): Record<string, unknown> => value && typeof value === 'object' ? value as Record<string, unknown> : {};
const asArray = <T,>(value: unknown): T[] => Array.isArray(value) ? value as T[] : [];
const fmt = (value: unknown) => value == null ? '—' : new Date(Number(value) * 1000).toLocaleString();
const num = (value: unknown) => typeof value === 'number' && Number.isFinite(value) ? value : 0;
const pct = (value: unknown) => `${Math.round(num(value) * 100)}%`;

function Heading({ eyebrow, title, detail, action }: { eyebrow: string; title: string; detail: string; action?: ReactNode }) {
  return <div className="data-heading"><div><div className="eyebrow"><span className="eyebrow-mark"/> {eyebrow}</div><h1>{title}</h1><p>{detail}</p></div>{action}</div>;
}
function Panel({ title, detail, children }: { title: string; detail?: string; children: ReactNode }) {
  return <section className="panel data-panel"><div className="data-panel-head"><div><h2>{title}</h2>{detail && <p>{detail}</p>}</div></div>{children}</section>;
}
function Empty({ children }: { children: ReactNode }) { return <div className="empty-state data-empty">{children}</div>; }
function DataTable({ children, minWidth = 650 }: { children: ReactNode; minWidth?: number }) { return <div className="table-wrap"><table style={{ minWidth }}>{children}</table></div>; }

export function DataPage({ page, data, notice, onRefresh, onRevoke, onSavePolicy, onRequireMfa, busy }: PageProps) {
  const payload = asRecord(data);
  const [search, setSearch] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('ALL');
  const [draft, setDraft] = useState<Policy>({ allow_below: 0.3, step_up_below: 0.7, weights: { ip: 0.4, browser: 0.3, operating_system: 0.1, transport: 0.1, client_sensor: 0.1 }, route_rules: [] });
  const [orgUsers, setOrgUsers] = useState<Record<string, unknown>[]>([]);
  const [orgBusy, setOrgBusy] = useState(false);
  const [orgError, setOrgError] = useState('');
  const [newUser, setNewUser] = useState({ username: '', email: '', password: '', role: 'member' });
  const [orgUnits, setOrgUnits] = useState<Record<string, unknown>[]>([]);
  const [orgApps, setOrgApps] = useState<Record<string, unknown>[]>([]);
  const [orgAppEvents, setOrgAppEvents] = useState<Record<string, unknown>[]>([]);
  const [newUnitName, setNewUnitName] = useState('');
  const [newUnitParent, setNewUnitParent] = useState('');
  const [newApp, setNewApp] = useState({ unit_id: '', name: '', base_url: '' });
  const [newAppKey, setNewAppKey] = useState('');
  const [newAppId, setNewAppId] = useState('');
  const [appActionReason, setAppActionReason] = useState('');
  const [copiedAppKey, setCopiedAppKey] = useState(false);
  const organizations = asArray<Record<string, unknown>>(payload.organizations);
  const selectedOrganization = organizations[0];
  const refreshOrganizationUsers = async () => {
    if (!selectedOrganization) return setOrgUsers([]);
    const result = await fetch(`/api/orgs/${encodeURIComponent(String(selectedOrganization.tenant_id))}/users`, { credentials: 'same-origin', cache: 'no-store' });
    const body = await result.json().catch(() => ({}));
    if (!result.ok) throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${result.status})`);
    setOrgUsers(asArray<Record<string, unknown>>(body.users));
  };
  useEffect(() => {
    if (page !== 'organization') return;
    setOrgError('');
    setOrgUnits(asArray<Record<string, unknown>>(payload.units));
    setOrgApps(asArray<Record<string, unknown>>(payload.apps));
    setOrgAppEvents(asArray<Record<string, unknown>>(payload.events));
    if (!newApp.unit_id && asArray<Record<string, unknown>>(payload.units)[0]) {
      setNewApp(current => ({ ...current, unit_id: String(asArray<Record<string, unknown>>(payload.units)[0].unit_id) }));
    }
    void refreshOrganizationUsers().catch(error => setOrgError(error instanceof Error ? error.message : 'Could not load organization members.'));
  }, [page, selectedOrganization?.tenant_id, data]);
  useEffect(() => { if (page === 'policy' && data) setDraft(data as Policy); }, [page, data]);

  if (page === 'organization') {
    const tenantId = String(selectedOrganization?.tenant_id || '');
    const csrf = String(payload.csrf_token || '');
    const actorRole = String(selectedOrganization?.role || '');
    const canManageUsers = actorRole === 'owner' || actorRole === 'administrator';
    const canRevokeUsers = canManageUsers || actorRole === 'security_analyst';
    const createUser = async (event: FormEvent) => {
      event.preventDefault(); setOrgError(''); setOrgBusy(true);
      try {
        const response = await fetch(`/api/orgs/${encodeURIComponent(tenantId)}/users`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(newUser) });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { if (body.detail?.code === 'RECENT_MFA_REQUIRED') onRequireMfa(); throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${response.status})`); }
        setNewUser({ username: '', email: '', password: '', role: 'member' }); await refreshOrganizationUsers();
      } catch (error) { setOrgError(error instanceof Error ? error.message : 'Could not add user.'); }
      finally { setOrgBusy(false); }
    };
    const updateRole = async (userId: unknown, role: string) => {
      setOrgError(''); setOrgBusy(true);
      try {
        const response = await fetch(`/api/orgs/${encodeURIComponent(tenantId)}/users/${Number(userId)}/role`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify({ role }) });
        const body = await response.json().catch(() => ({})); if (!response.ok) { if (body.detail?.code === 'RECENT_MFA_REQUIRED') onRequireMfa(); throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${response.status})`); } await refreshOrganizationUsers();
      } catch (error) { setOrgError(error instanceof Error ? error.message : 'Could not update role.'); }
      finally { setOrgBusy(false); }
    };
    const revokeMemberSessions = async (userId: unknown) => {
      setOrgError(''); setOrgBusy(true);
      try {
        const response = await fetch(`/api/orgs/${encodeURIComponent(tenantId)}/users/${Number(userId)}/revoke`, { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf } });
        const body = await response.json().catch(() => ({})); if (!response.ok) { if (body.detail?.code === 'RECENT_MFA_REQUIRED') onRequireMfa(); throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${response.status})`); } await refreshOrganizationUsers();
      } catch (error) { setOrgError(error instanceof Error ? error.message : 'Could not revoke user sessions.'); }
      finally { setOrgBusy(false); }
    };
    const createUnit = async (event: FormEvent) => {
      event.preventDefault(); setOrgError(''); setOrgBusy(true);
      try {
        const response = await fetch('/api/org/units', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify({ name: newUnitName, parent_unit_id: newUnitParent || null }) });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { if (body.detail?.code === 'RECENT_MFA_REQUIRED') onRequireMfa(); throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${response.status})`); }
        setNewUnitName(''); setNewUnitParent(''); onRefresh();
      } catch (error) { setOrgError(error instanceof Error ? error.message : 'Could not create business unit.'); }
      finally { setOrgBusy(false); }
    };
    const registerApp = async (event: FormEvent) => {
      event.preventDefault(); setOrgError(''); setOrgBusy(true); setNewAppKey('');
      try {
        const response = await fetch('/api/org/apps', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(newApp) });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { if (body.detail?.code === 'RECENT_MFA_REQUIRED') onRequireMfa(); throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${response.status})`); }
        setNewAppKey(String(body.app_key)); setNewAppId(String(body.app_id)); setNewApp(current => ({ ...current, name: '', base_url: '' })); onRefresh();
      } catch (error) { setOrgError(error instanceof Error ? error.message : 'Could not register website.'); }
      finally { setOrgBusy(false); }
    };
    const controlApp = async (appId: string, mode: string) => {
      const reason = appActionReason.trim();
      if (reason.length < 5) { setOrgError('Add a short reason before changing a website control.'); return; }
      setOrgError(''); setOrgBusy(true);
      try {
        const response = await fetch(`/api/org/apps/${encodeURIComponent(appId)}/control`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify({ mode, reason }) });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) { if (body.detail?.code === 'RECENT_MFA_REQUIRED') onRequireMfa(); throw new Error(typeof body.detail === 'string' ? body.detail : body.detail?.message || `Request failed (${response.status})`); }
        setOrgError(''); setAppActionReason(''); onRefresh();
      } catch (error) { setOrgError(error instanceof Error ? error.message : 'Could not update the website control.'); }
      finally { setOrgBusy(false); }
    };
    const copyAppKey = async () => {
      try {
        await navigator.clipboard.writeText(
          `CONTEXTLATCH_CONTROL_URL=${window.location.origin}\nCONTEXTLATCH_APP_ID=${newAppId}\nCONTEXTLATCH_APP_KEY=${newAppKey}`,
        );
        setCopiedAppKey(true); window.setTimeout(() => setCopiedAppKey(false), 1500);
      } catch { setOrgError('Clipboard access was denied. Select and copy the connection settings manually.'); }
    };
    const eventRows = orgAppEvents;
    const onlineApps = orgApps.filter(app => app.connection === 'connected').length;
    const canManageApps = actorRole === 'owner' || actorRole === 'administrator';
    return <><Heading eyebrow="ORGANIZATION SECURITY" title="Organization portfolio" detail="Group business units and their protected websites. A site is monitored only after its server adapter connects and reports decisions." action={<button className="button button-secondary" onClick={() => onRefresh()}>Refresh portfolio</button>}/>
      {!selectedOrganization ? <Panel title="No organization is available"><Empty>Create an organization from the sign-in screen, then sign in with its organization ID.</Empty></Panel> : <>
        <div className="data-kpi-grid four"><Kpi label="PARENT ORGANIZATION" value={String(selectedOrganization.name || '—')} detail="Current authenticated tenant"/><Kpi label="BUSINESS UNITS" value={orgUnits.length} detail="Company groups registered here"/><Kpi label="PROTECTED WEBSITES" value={orgApps.length} detail={`${onlineApps} reporting within the last five minutes`}/><Kpi label="RECENT SITE DECISIONS" value={eventRows.length} detail="Signed events from registered site agents"/></div>
        <div className="research-note"><b>How this portfolio works</b><span>Register each subsidiary or business unit, then add its website. Registration creates a unique server key for that site. The site must install a ContextLatch host adapter to poll controls, enforce them in its own request flow, acknowledge changes, and send minimized decision events. An unconnected website is never marked as protected.</span></div>
        {canManageApps && <div className="data-two-column"><Panel title="Add a business unit or subsidiary" detail="Create the parent group and nest subsidiaries or departments under it."><form className="org-member-form" onSubmit={createUnit}><label>Unit name<input minLength={2} maxLength={100} required value={newUnitName} onChange={event => setNewUnitName(event.target.value)} placeholder="JC Security"/></label><label>Parent unit<select value={newUnitParent} onChange={event => setNewUnitParent(event.target.value)}><option value="">Top-level under {String(selectedOrganization.name || 'organization')}</option>{orgUnits.map(unit => <option key={String(unit.unit_id)} value={String(unit.unit_id)}>{String(unit.name)}</option>)}</select></label><button className="button button-primary" disabled={orgBusy || newUnitName.trim().length < 2}>{orgBusy ? 'Saving…' : 'Add unit'}</button></form></Panel><Panel title="Register a protected website" detail="Use the canonical HTTPS origin. A website key is shown once after registration."><form className="org-member-form" onSubmit={registerApp}><label>Business unit<select required value={newApp.unit_id} onChange={event => setNewApp({ ...newApp, unit_id: event.target.value })}><option value="">Choose a unit</option>{orgUnits.map(unit => <option key={String(unit.unit_id)} value={String(unit.unit_id)}>{String(unit.name)}</option>)}</select></label><label>Website name<input minLength={2} maxLength={120} required value={newApp.name} onChange={event => setNewApp({ ...newApp, name: event.target.value })} placeholder="Customer portal"/></label><label>Website origin<input type="url" required value={newApp.base_url} onChange={event => setNewApp({ ...newApp, base_url: event.target.value })} placeholder="https://portal.example.com"/></label><button className="button button-primary" disabled={orgBusy || !newApp.unit_id}>{orgBusy ? 'Registering…' : 'Register website'}</button></form></Panel></div>}
        {newAppKey && <Panel title="Website connection details — copy now" detail="The key is shown once. Configure it only in the separate website's server environment; never put it in browser code or a public repository."><div className="app-key-reveal"><code>{`CONTEXTLATCH_CONTROL_URL=${window.location.origin}\nCONTEXTLATCH_APP_ID=${newAppId}\nCONTEXTLATCH_APP_KEY=${newAppKey}`}</code><button className="button button-secondary" onClick={() => void copyAppKey()}>{copiedAppKey ? 'Copied' : 'Copy settings'}</button></div><p className="data-source-note">Set these three variables on the host service, then restart it. The key authenticates the server adapter; protected requests fail closed if the connection is unavailable or disconnected.</p></Panel>}
        <Panel title="Business units and protected websites" detail="Live check-ins and decision summaries from installed host middleware; disconnected sites remain visibly separate.">{orgUnits.length === 0 ? <Empty>No business units yet. Add a unit above to start organizing protected websites.</Empty> : <div className="org-unit-list">{orgUnits.map(unit => { const unitApps = orgApps.filter(app => app.unit_id === unit.unit_id); const parent = orgUnits.find(candidate => candidate.unit_id === unit.parent_unit_id); return <section className="org-unit-card" key={String(unit.unit_id)}><div className="org-unit-head"><div><span className="eyebrow">{parent ? `SUBSIDIARY · ${String(parent.name)}` : 'BUSINESS UNIT'}</span><h3>{String(unit.name)}</h3></div><span className="data-badge">{unitApps.length} website{unitApps.length === 1 ? '' : 's'}</span></div>{unitApps.length === 0 ? <Empty>No websites registered for this business unit.</Empty> : <div className="table-wrap"><table style={{ minWidth: 1120 }}><thead><tr><th>WEBSITE</th><th>CONNECTION</th><th>LAST DECISION</th><th>DRIFT</th><th>TRAINED ML · ADVISORY</th><th>CONTROL</th><th>HOST ACK</th><th>ACTIONS</th></tr></thead><tbody>{unitApps.map(app => <tr key={String(app.app_id)}><td><strong>{String(app.name)}</strong>{app.app_id === 'context-lab' ? <a className="org-site-link" href="/session-lab/" target="_blank" rel="noreferrer">Open protected demo ↗</a> : <a className="org-site-link" href={String(app.base_url)} target="_blank" rel="noopener noreferrer">{String(app.base_url)} ↗</a>}<small>App ID: <code>{String(app.app_id)}</code></small></td><td><span className={`data-badge ${app.connection === 'connected' ? 'verified' : app.connection === 'stale' ? 'attention' : 'info'}`}>{String(app.connection).replaceAll('_', ' ')}</span><small>{app.last_seen ? `Last report ${fmt(app.last_seen)}` : 'Waiting for the website adapter'}</small></td><td>{String(app.last_decision || 'No decisions received')}</td><td>{app.drift_score == null ? '—' : `${(num(app.drift_score) * 100).toFixed(0)} / 100`}</td><td>{app.ml_status === 'scored' && app.ml_score != null ? <><strong>{(num(app.ml_score) * 100).toFixed(1)}%</strong><small>{String(app.ml_model || 'Trained reference model')} · advisory only</small></> : String(app.ml_status || 'No model score yet')}</td><td>{String(app.control_mode).replaceAll('_', ' ')}</td><td>{app.control_acknowledged ? `Applied · ${fmt(app.last_acknowledged_at)}` : 'Pending host acknowledgement'}{app.last_control_error != null && <small>{String(app.last_control_error)}</small>}</td><td>{canManageApps && <div className="org-app-actions"><select aria-label={`Control for ${String(app.name)}`} value="" disabled={orgBusy} onChange={event => { if (event.target.value) void controlApp(String(app.app_id), event.target.value); }}><option value="">Choose action…</option><option value="monitor">Resume monitoring</option><option value="step_up">Require step-up</option><option value="restrict_sensitive">Restrict sensitive writes</option><option value="revoke_sessions">Revoke website sessions</option></select></div>}</td></tr>)}</tbody></table></div>}</section>; })}</div>}{canManageApps && orgApps.length > 0 && <label className="org-action-reason">Reason for the next site control<input minLength={5} maxLength={300} value={appActionReason} onChange={event => setAppActionReason(event.target.value)} placeholder="Explain the security reason for this change"/></label>}<p className="data-source-note">A control change is versioned and takes effect in the website middleware. Step-up, sensitive-write restriction, or session revocation is shown as applied only after the host acknowledges it. The trained model is advisory; deterministic policy controls access.</p></Panel>
        <Panel title="Latest website decisions" detail="Live host middleware outcomes with policy drift and a separate advisory model score. No raw IP, browser header, cookie, or session credential is sent here.">{eventRows.length === 0 ? <Empty>Open the protected demo, sign in, then check a request to populate this live feed.</Empty> : <DataTable minWidth={900}><thead><tr><th>TIME</th><th>WEBSITE</th><th>ROUTE</th><th>DECISION</th><th>DRIFT</th><th>TRAINED ML</th><th>CHANGED SIGNALS</th></tr></thead><tbody>{eventRows.map(item => <tr key={String(item.event_id)}><td>{fmt(item.received_at)}</td><td>{String(orgApps.find(app => app.app_id === item.app_id)?.name || item.app_id)}</td><td><code>{String(item.route)}</code></td><td><span className={`data-badge ${String(item.decision).toLowerCase()}`}>{String(item.decision)}</span></td><td>{item.drift_score == null ? '—' : `${(num(item.drift_score) * 100).toFixed(0)} / 100`}</td><td>{item.ml_status === 'scored' && item.ml_score != null ? `${(num(item.ml_score) * 100).toFixed(1)}% · ${String(item.ml_model || 'model')} · advisory` : String(item.ml_status || 'not scored')}</td><td>{asArray<string>(item.changed_signals).join(', ') || 'No changed signal'}</td></tr>)}</tbody></DataTable>}</Panel>
        {canManageUsers && <Panel title="Add an organization member" detail="Members and their roles apply to the parent organization. New accounts enroll an authenticator at first sign-in."><form className="org-member-form" onSubmit={createUser}><label>Username<input minLength={3} maxLength={64} required value={newUser.username} onChange={event => setNewUser({ ...newUser, username: event.target.value })}/></label><label>Email<input type="email" required value={newUser.email} onChange={event => setNewUser({ ...newUser, email: event.target.value })}/></label><label>Temporary password<input type="password" minLength={8} required value={newUser.password} onChange={event => setNewUser({ ...newUser, password: event.target.value })}/></label><label>Role<select value={newUser.role} onChange={event => setNewUser({ ...newUser, role: event.target.value })}><option value="member">Member</option><option value="security_analyst">Security analyst</option><option value="auditor">Auditor</option><option value="administrator">Administrator</option></select></label><button className="button button-primary" disabled={orgBusy}>Add member</button></form></Panel>}
        <Panel title="Organization members" detail="Roles are stored on the tenant membership. Session revocation invalidates that member's active sessions immediately.">{orgUsers.length === 0 ? <Empty>No users are returned for this organization.</Empty> : <DataTable minWidth={850}><thead><tr><th>ACCOUNT</th><th>ROLE</th><th>MFA</th><th>STATUS</th><th>ACTIONS</th></tr></thead><tbody>{orgUsers.map(user => <tr key={String(user.id)}><td><strong>{String(user.username)}</strong><small>{String(user.email)}</small></td><td>{canManageUsers ? <select aria-label={`Role for ${String(user.username)}`} value={String(user.role)} disabled={orgBusy} onChange={event => void updateRole(user.id, event.target.value)}><option value="owner">Owner</option><option value="administrator">Administrator</option><option value="security_analyst">Security analyst</option><option value="auditor">Auditor</option><option value="member">Member</option></select> : String(user.role).replaceAll('_', ' ')}</td><td>{user.mfa_enabled ? 'Enrolled' : 'Required at next sign-in'}</td><td>{user.active ? 'Active' : 'Disabled'}</td><td>{canRevokeUsers && <button className="button button-danger" disabled={orgBusy} onClick={() => void revokeMemberSessions(user.id)}>Revoke sessions</button>}</td></tr>)}</tbody></DataTable>}</Panel>
      </>}{orgError && <p className="data-error" role="alert">{orgError}</p>}{notice && <p className="data-notice" role="status">{notice}</p>}</>;
  }

  if (page === 'sessions') {
    const sessions = asArray<SessionRecord>(payload.sessions);
    return <><Heading eyebrow="IDENTITY & ACCESS" title="Session inventory" detail="Each row comes from the persistent session table. Session references are one-way hashes, never bearer credentials." action={<button className="button button-secondary" onClick={onRefresh}>Refresh</button>}/>
      <div className="data-kpi-grid"><Kpi label="ACTIVE NOW" value={num(payload.active_count)} detail="Not revoked or expired"/><Kpi label="RECORDED SESSIONS" value={num(payload.total_count)} detail="Most recent 200 for this account"/><Kpi label="DATA SOURCE" value={String(payload.storage_engine || 'Configured')} detail="Live application records"/></div>
      <Panel title="Authenticated sessions" detail="A session is created only after password and TOTP verification. Revoke requires a recent authenticator check.">
        {sessions.length === 0 ? <Empty>No session records are available.</Empty> : <DataTable minWidth={920}><thead><tr><th>SESSION</th><th>STATE</th><th>STARTED</th><th>LAST SEEN</th><th>LAST DECISION</th><th>EVENTS</th><th/></tr></thead><tbody>{sessions.map(item => <tr key={item.session_ref}><td><strong>{item.current ? 'This browser' : `Session ${item.session_ref.slice(0, 10)}`}</strong><small>{item.session_ref.slice(-10)}</small></td><td><span className={`data-badge ${item.status}`}>{item.status}{item.current ? ' · current' : ''}</span></td><td>{fmt(item.created_at)}</td><td>{fmt(item.last_seen)}</td><td>{item.last_decision || '—'}</td><td>{item.event_count}</td><td>{item.status === 'active' && !item.current && <button className="button button-danger" disabled={busy} onClick={() => onRevoke(item.session_ref)}>Revoke</button>}</td></tr>)}</tbody></DataTable>}
      </Panel>
      <Panel title="Current-session baseline" detail="Values captured by the service after successful MFA. For a local run, the IP may be loopback; it is not a geolocation result.">
        {sessions.find(item => item.current) ? <div className="signal-card-grid">{Object.entries(sessions.find(item => item.current)!.context).map(([key, value]) => <div className="signal-card" key={key}><span>{key.replaceAll('_', ' ')}</span><strong>{value || 'Unavailable'}</strong></div>)}</div> : <Empty>No current session is listed.</Empty>}
      </Panel>
      {notice && <p className="data-notice" role="status">{notice}</p>}</>;
  }

  if (page === 'evidence') {
    const evidence = asArray<EvidenceRecord>(payload.evidence);
    const signals = asArray<Record<string, unknown>>(payload.signals);
    return <><Heading eyebrow="EVIDENCE-AWARE POLICY" title="Signal provenance" detail="A signal can change without proving identity. This view separates what the server observed from what a client asserted or a lookup inferred." action={<button className="button button-secondary" onClick={onRefresh}>Refresh evidence</button>}/>
      <div className="data-kpi-grid four"><Kpi label="CURRENT DECISION" value={String(payload.decision || '—')} detail={String(payload.sensitivity || 'normal').toUpperCase() + ' action sensitivity'}/><Kpi label="POLICY VERSION" value={String(payload.policy_version || '—')} detail="Recorded with each evaluated request"/><Kpi label="SIGNALS COMPARED" value={signals.length} detail="Configured context fields"/><Kpi label="REASON CODES" value={asArray<string>(payload.reason_codes).length} detail={asArray<string>(payload.reason_codes).join(' · ') || 'No escalation reason'}/></div>
      <Panel title="Evidence observed for this request" detail="Values are minimized. Freshness is based on the observation timestamp; unknown means the provider does not supply an age that can be validated.">
        {evidence.length === 0 ? <Empty>No evidence records were returned for this request.</Empty> : <DataTable minWidth={1060}><thead><tr><th>SIGNAL</th><th>MINIMIZED VALUE</th><th>PROVENANCE</th><th>FRESHNESS</th><th>VALIDATION</th><th>DECISION LIMITATION</th></tr></thead><tbody>{evidence.map(item => <tr key={item.name}><td><strong>{item.name.replaceAll('_',' ')}</strong><small>{item.changed ? 'Changed from baseline' : 'Compared with baseline'}</small></td><td><code>{item.value == null ? 'Unavailable' : String(item.value)}</code></td><td><span className={`data-badge ${item.source}`}>{item.source.replaceAll('_',' ')}</span></td><td><span className={`data-badge ${item.freshness}`}>{item.freshness}</span><small>{item.age_seconds == null ? 'age unknown' : `${item.age_seconds}s old`}</small></td><td>{item.validated ? 'Validated source' : 'Not independently validated'}<small>{item.validation || 'No validation method recorded'}</small></td><td>{item.limitation || 'No limitation recorded'}</td></tr>)}</tbody></DataTable>}
      </Panel>
      <div className="data-two-column"><Panel title="Decision reasons" detail="Reason codes are emitted by the shared backend policy engine.">{asArray<string>(payload.reason_codes).length ? <div className="policy-steps">{asArray<string>(payload.reason_codes).map(reason => <div key={reason}><b>{reason.replaceAll('_',' ')}</b><span>Recorded for this request</span></div>)}</div> : <Empty>No escalation reason was recorded.</Empty>}</Panel><Panel title="Interpretation boundary" detail="What the current sources do and do not establish."><div className="stat-list"><Stat label="Direct peer address" value="Server-observed connection peer; may be a proxy"/><Stat label="Browser and OS" value="Client-asserted; can be changed"/><Stat label="Country / ASN" value="IP-derived estimate; not physical location"/><Stat label="Forwarded headers" value="Ignored unless host validates proxy chain"/></div></Panel></div>
      <p className="data-source-note">{String(payload.source_note || 'Live values come from the current request and the authenticated session baseline stored by this service.')}</p>
    </>;
  }

  if (page === 'events') {
    const events = asArray<EventRecord>(payload.events);
    const integrity = asRecord(payload.integrity);
    const integrityVerified = integrity.verified === true;
    const visible = events.filter(item => (decisionFilter === 'ALL' || item.decision === decisionFilter) && `${item.event_type} ${item.decision || ''} ${JSON.stringify(item.detail || {})}`.toLowerCase().includes(search.toLowerCase()));
    return <><Heading eyebrow="AUDIT & INVESTIGATION" title="Event timeline" detail={`${num(payload.total)} persisted events in the current account scope. Search is applied to the records loaded from the service.`} action={<button className="button button-secondary" onClick={onRefresh}>Refresh</button>}/>
      <Panel title="Audit integrity check" detail={`The backend recomputes SHA-256 links over retained ${String(payload.storage_engine || 'database')} events whenever this page is loaded.`}>
        <div className={`audit-integrity ${integrityVerified ? 'verified' : 'failed'}`} role="status">
          <span className="audit-integrity-mark">{integrityVerified ? '✓' : '!'}</span>
          <div><strong>{integrityVerified ? 'Retained event chain verified' : 'Event chain verification failed'}</strong>
            <p>{integrityVerified
              ? `${num(integrity.checked_events).toLocaleString()} stored events checked${integrity.checked_at ? ` · checked ${fmt(integrity.checked_at)}` : ''}. This confirms the retained rows match their stored links.`
              : `${num(integrity.checked_events).toLocaleString()} events checked before the first mismatch${integrity.first_invalid_event_id ? ` at event #${integrity.first_invalid_event_id}` : ''}. Refresh after preserving the database for investigation.`}</p>
          </div>
          <span className={`data-badge ${integrityVerified ? 'verified' : 'revoked'}`}>{String(integrity.status || 'unavailable').replaceAll('_', ' ')}</span>
        </div>
        <p className="data-source-note">Integrity scope: this detects edits, removals, or reordering inside retained records. The hash chain is stored in the same database, so it is not independent proof against an administrator who can rewrite that database; external signing or anchoring would be needed for that.</p>
      </Panel>
      <Panel title="Recorded activity" detail={`Timestamp, action, policy decision, and privacy-minimized event detail from ${String(payload.storage_engine || 'the configured data store')}.`}>
      <div className="data-toolbar"><input aria-label="Search events" placeholder="Search event text" value={search} onChange={event => setSearch(event.target.value)}/><select aria-label="Filter by decision" value={decisionFilter} onChange={event => setDecisionFilter(event.target.value)}><option>ALL</option><option>ALLOW</option><option>STEP_UP</option><option>RESTRICT</option><option>REVOKE</option></select></div>
        {visible.length === 0 ? <Empty>{events.length === 0 ? 'No audit events have been recorded yet.' : 'No loaded events match those filters.'}</Empty> : <div className="event-list data-events">{visible.map(item => <div className="event-row" key={item.event_id}><span className={`event-marker ${(item.decision || '').toLowerCase()}`}/><div className="event-copy"><strong>{item.event_type}</strong><small>{eventSummary(item)}</small></div><span className={`event-decision ${(item.decision || '').toLowerCase()}`}>{item.decision || 'EVENT'}</span><time>{fmt(item.created_at)}</time></div>)}</div>}
      </Panel><p className="data-source-note">Records shown are real events from this service. A quiet table means this installation has not generated those events; it is not backfilled with sample activity.</p></>;
  }

  if (page === 'analytics') {
    const summary = asRecord(payload.summary);
    const days = asArray<Record<string, unknown>>(payload.daily);
    const max = Math.max(1, ...days.map(item => num(item.events)));
    return <><Heading eyebrow="OBSERVED SERVICE ACTIVITY" title="Security analytics" detail={`Last ${num(payload.period_days)} days · ${String(payload.source || 'SQLite application event aggregates')}.`}/>
      <div className="data-kpi-grid five"><Kpi label="EVENTS" value={num(summary.events)} detail="Persisted in selected period"/><Kpi label="ALLOW" value={num(summary.allows)} detail="Policy accepted request" tone="green"/><Kpi label="STEP-UP" value={num(summary.step_ups)} detail="Authenticator challenge" tone="amber"/><Kpi label="RESTRICT" value={num(summary.restrictions)} detail="Sensitive action held" tone="amber"/><Kpi label="REVOKE" value={num(summary.revokes)} detail="Session denied or ended" tone="red"/></div>
      <div className="data-two-column"><Panel title="Daily recorded events" detail="Bar height is scaled to the largest day in this result; dates without events are not fabricated.">
        {days.length === 0 ? <Empty>No events in this time window. The chart will populate from real requests.</Empty> : <div className="daily-chart" role="img" aria-label="Daily event counts from saved audit records">{days.map(item => <div className="daily-column" key={String(item.day)} title={`${item.day}: ${num(item.events)} events`}><div className="daily-stack" style={{ height: `${Math.max(3, num(item.events) / max * 100)}%` }}><i/></div><small>{String(item.day).slice(5)}</small><b>{num(item.events)}</b></div>)}</div>}
      </Panel><Panel title="Current account totals" detail={`Counts query the same ${String(payload.storage_engine || 'configured')} session and audit tables as the session inventory.`}><div className="stat-list"><Stat label="All recorded sessions" value={num(summary.sessions)}/><Stat label="Currently active sessions" value={num(summary.active_sessions)}/><Stat label="Average observed drift" value={summary.average_drift == null ? 'No scored requests' : num(summary.average_drift).toFixed(3)}/><Stat label="Data store" value={String(payload.storage_engine || 'Configured')}/></div></Panel></div>
      <p className="data-source-note">No model accuracy, threat count, or “attack prevented” metric is inferred from these operational counts.</p></>;
  }

  if (page === 'model') {
    const profileStatus = String(payload.status || 'unavailable');
    const minimum = Math.max(1, num(payload.minimum_observations));
    const observations = num(payload.observations);
    const progress = Math.min(100, Math.round(observations / minimum * 100));
    const request = asRecord(payload.current_request);
    const detectorRanks = asRecord(request.detector_percentiles);
    const sources = asRecord(payload.source_counts);
    const datasetModel = asRecord(payload.dataset_trained_model);
    const datasetRequest = asRecord(payload.current_request_dataset_model);
    const datasetChanges = asRecord(datasetRequest.new_context);
    const attackLabRuns = asArray<Record<string, unknown>>(payload.controlled_attack_lab_runs);
    const latestAttackLabRun = attackLabRuns[0];
    const attackRunLiveModel = asRecord(latestAttackLabRun?.live_model);
    const attackRunDatasetModel = asRecord(latestAttackLabRun?.dataset_model);
    const attackRunModelContext = asRecord(attackRunDatasetModel.new_context);
    const attackRunEvidence = asArray<Record<string, unknown>>(latestAttackLabRun?.evidence);
    const attackRunSignalDeltas = asArray<Record<string, unknown>>(latestAttackLabRun?.signal_deltas);
    return <><Heading eyebrow="LIVE EXPERIMENTAL MACHINE LEARNING" title="Session anomaly model" detail="Isolation Forest and Local Outlier Factor remain analyst-only. The pretrained IAM-UEBA model can place a single sensitive write on a temporary MFA hold." action={<button className="button button-secondary" onClick={onRefresh}>Refresh model status</button>}/>
      <div className="model-overview-card"><div className={`model-state-dot ${profileStatus === 'ready' ? 'ready' : profileStatus}`}/><div><span className={`data-badge ${profileStatus}`}>{profileStatus === 'ready' ? 'ACTIVE · EXPERIMENTAL' : profileStatus.toUpperCase()}</span><h2>{String(payload.active_model || 'Isolation Forest + Local Outlier Factor')}</h2><p>{String(payload.reason || 'The live detector is experimental. No accuracy or false-challenge rate has been established.')}</p></div><div className="model-progress"><div><i style={{ width: `${progress}%` }}/></div><small>{observations.toLocaleString()} / {minimum.toLocaleString()} distinct samples · {progress}% of warm-up</small></div></div>
      <div className="data-kpi-grid four"><Kpi label="PROFILE STATUS" value={profileStatus === 'ready' ? 'Scoring' : profileStatus === 'learning' ? 'Learning' : 'Unavailable'} detail={`${observations.toLocaleString()} real distinct observations`}/><Kpi label="TRAINING ROWS" value={num(payload.training_count) || '—'} detail="Earlier temporal portion used to fit" tone="green"/><Kpi label="CALIBRATION ROWS" value={num(payload.calibration_count) || '—'} detail="Later holdout used to set threshold" tone="amber"/><Kpi label="CURRENT REQUEST" value={request.anomalous === true ? 'Flagged' : request.status === 'ready' ? 'Not flagged' : 'Not scored'} detail={request.percentile == null ? 'Warm-up or score unavailable' : `Lower-tail rank: ${num(request.percentile).toFixed(1)}th percentile`} tone={request.anomalous === true ? 'amber' : ''}/></div>
      <Panel title="Pretrained IAM-UEBA model · live context trigger" detail="The shipped HistGradientBoosting model scores the observed request using the benchmark's 17-feature schema. A reference-threshold crossing can pause one high-sensitivity write for fresh MFA; the score is not an attack probability.">
        <div className="data-kpi-grid four"><Kpi label="MODEL STATUS" value={String(datasetRequest.status || datasetModel.status || 'unavailable').toUpperCase()} detail={String(datasetModel.model || 'IAM-UEBA model artifact')}/><Kpi label="CURRENT PROXY SCORE" value={typeof datasetRequest.score === 'number' ? `${(datasetRequest.score * 100).toFixed(1)} / 100` : 'Not scored'} detail="Score for the dataset's session-mismatch proxy label; not an attack probability" tone={datasetRequest.reference_threshold_exceeded === true ? 'amber' : ''}/><Kpi label="REFERENCE THRESHOLD" value={typeof datasetRequest.reference_threshold === 'number' ? `${(datasetRequest.reference_threshold * 100).toFixed(1)} / 100` : 'Unavailable'} detail={datasetRequest.reference_threshold_exceeded === true ? 'Current score exceeds the benchmark reference' : 'Current score is below the benchmark reference'}/><Kpi label="PRIOR SESSIONS" value={num(datasetRequest.prior_sessions_used)} detail="Other stored sessions for this account and organization"/></div>
        <div className="data-two-column"><Panel title="Observed context signals used" detail="These are transformed features from this request and prior authenticated session baselines; raw IP and full User-Agent are not sent to the estimator."><div className="stat-list">{Object.entries(datasetChanges).map(([name, value])=><Stat key={name} label={`New ${name.replaceAll('_', ' ')}`} value={value === null ? 'Unavailable' : value === true ? 'Yes' : value === false ? 'No' : String(value)}/>)}</div><p className="data-source-note">{String(datasetRequest.interpretation || datasetModel.scope || 'The score is advisory outside the narrow sensitive-action hold.')}</p></Panel><Panel title="What the threshold means" detail="The displayed reference threshold comes from IAM-UEBA calibration; it is not a measured browser-session threshold."><div className="model-boundary"><strong>Live input</strong><p>{String(asRecord(datasetRequest.input_provenance).history || 'Session history is loaded from this account’s server-side session records.')}</p><strong>Evaluation boundary</strong><p>The training outcome is a recorded session-mismatch flag, not a verified attack. Cloud IAM to this web application is a domain transfer; live detection quality is not established.</p><strong>Action</strong><p>For high or critical middleware write routes, a crossing places only that request on a ten-minute hold. Fresh TOTP grants one retry for the same session, method, and path. The normal deterministic policy still controls step-up, restriction, and session revocation.</p></div></Panel></div>
      </Panel>
      <Panel title="Attack Lab → main-console enforcement and model output" detail="Every run shown here was sent by the local Attack Lab to the main console's shared policy and model scorers using synthetic context. It never changes or revokes the signed-in session.">
        {!latestAttackLabRun ? <Empty>No connected Attack Lab run yet. Open the local lab, select a scenario, and run it against the main console.</Empty> : <>
          <div className="data-kpi-grid four"><Kpi label="LATEST SCENARIO" value={String(latestAttackLabRun.title || 'Controlled scenario')} detail={new Date(num(latestAttackLabRun.created_at) * 1000).toLocaleString()}/><Kpi label="POLICY / ENFORCEMENT" value={`${String(latestAttackLabRun.decision || '—')} / ${String(latestAttackLabRun.enforcement || '—')}`} detail={`Simulated HTTP ${num(latestAttackLabRun.http_status)} · ${latestAttackLabRun.route_ran === true ? 'route ran' : 'route blocked'}`} tone={latestAttackLabRun.enforcement === 'ALLOW' ? 'green' : 'amber'}/><Kpi label="LIVE IF + LOF" value={attackRunLiveModel.percentile == null ? String(attackRunLiveModel.status || 'not scored') : `${num(attackRunLiveModel.percentile).toFixed(1)}th percentile`} detail="Read-only score on synthetic features; not an attack probability" tone={attackRunLiveModel.anomalous === true ? 'amber' : ''}/><Kpi label="IAM-UEBA PROXY SCORE" value={typeof attackRunDatasetModel.score === 'number' ? `${(num(attackRunDatasetModel.score) * 100).toFixed(1)} / 100` : String(attackRunDatasetModel.status || 'unavailable')} detail={latestAttackLabRun.model_hold === true ? 'Simulated sensitive-write MFA hold' : 'Not an attack probability; threshold crossing is required for a hold'}/></div>
          <div className="data-two-column"><Panel title="Simulated signal evidence" detail={`Sensitivity: ${String(latestAttackLabRun.sensitivity || '—')} · method: ${String(latestAttackLabRun.method || '—')} · policy reasons: ${asArray<string>(latestAttackLabRun.reason_codes).join(', ') || 'none'}`}><div className="stat-list">{attackRunSignalDeltas.length ? attackRunSignalDeltas.map((item, index)=><Stat key={`${String(item.name)}-${index}`} label={`${String(item.name || 'signal')} · ${String(item.source || 'unknown')} · ${String(item.freshness || 'unknown')}`} value={`${item.before == null ? 'unavailable' : String(item.before)} → ${item.after == null ? 'unavailable' : String(item.after)} · ${item.changed === true ? 'CHANGED' : 'MATCH'}`}/>) : attackRunEvidence.map((item, index)=><Stat key={`${String(item.name)}-${index}`} label={`${String(item.name || 'signal')} · ${String(item.source || 'unknown')} · ${String(item.freshness || 'unknown')}`} value={item.changed === true ? 'changed' : item.value == null ? 'unavailable' : String(item.value)}/>)}</div><p className="data-source-note">{String(latestAttackLabRun.warning || 'Controlled test data only.')}</p></Panel><Panel title="Enforcement interpretation" detail="A simulated result demonstrates which layer responds, not that an attack occurred."><div className="model-boundary"><strong>Deterministic policy</strong><p>{String(latestAttackLabRun.decision || 'No decision')} at drift {num(latestAttackLabRun.policy_score).toFixed(2)}; the protected demo route {latestAttackLabRun.route_ran === true ? 'ran' : 'was blocked'}.</p><strong>Model boundary</strong><p>{String(latestAttackLabRun.model_hold_reason || 'The ML score is advisory unless the sensitive-write reference threshold is exceeded.')}</p><strong>Session safety</strong><p>{latestAttackLabRun.actual_session_unchanged === true ? 'The real console session and baseline remain unchanged.' : 'Session state was not reported.'}</p><a className="inline-link" href="/attack-lab/">Open Attack Lab and run another case →</a></div></Panel></div>
          <p className="data-source-note"><strong>IAM-UEBA scenario context:</strong> {Object.entries(attackRunModelContext).map(([name, value]) => `${name.replaceAll('_', ' ')} ${value === true ? 'new versus baseline' : value === false ? 'matches baseline/history' : 'unknown'}`).join(' · ') || 'No feature explanation returned'}. These are model input explanations, not attack labels.</p>
        </>}
      </Panel>
      <div className="data-two-column"><Panel title="What is actually in this profile?" detail="Counts come from this account's persisted SQLite observations. Repeated identical vectors are deduplicated."><div className="stat-list">{Object.entries(sources).map(([source, value])=><Stat key={source} label={source.replaceAll('_',' ')} value={num(asRecord(value).count)}/>)}{Object.keys(sources).length === 0 && <Stat label="Profile samples" value="No saved observations yet"/>}<Stat label="Training persistence" value={String(payload.model_persistence || 'Feature samples are stored locally; fitted estimators are rebuilt from them.')}/></div></Panel><Panel title="Connected local attack lab" detail="Run synthetic signal changes through the main console policy and model scorers without modifying your signed-in session."><div className="policy-steps"><div><b>1 · OPEN THE LAB</b><span>Choose an IP, browser, operating-system, HTTP/HTTPS, evidence-freshness, method, or sensitivity scenario.</span></div><div><b>2 · WATCH ENFORCEMENT</b><span>The isolated request runs through the shared middleware. The main console reports ALLOW, STEP-UP, RESTRICT, REVOKE, or an eligible trained-model write hold.</span></div><div><b>3 · INSPECT REAL MODEL OUTPUT</b><span>IF+LOF and IAM-UEBA score the selected synthetic features. Scores are not probabilities, synthetic observations are not added to training history, and only the narrow write-hold threshold can trigger a model action.</span></div><div><b>4 · CHECK THE CONSOLE</b><span>Return to Overview for the latest controlled enforcement warning, or stay on this page to review model outputs and recent lab runs.</span></div></div><p className="data-source-note"><a className="inline-link" href="/attack-lab/">Open Connected Attack Lab →</a> Results use isolated test state only. The live account baseline, step-up state, session validity, analytics, and incident records are unchanged. No external host is contacted and no real attack is claimed.</p></Panel></div>
      <div className="data-two-column"><Panel title="Detector evidence for current request" detail="Ranks are relative to this profile's calibration observations, not attack probabilities."><div className="stat-list"><Stat label="Isolation Forest rank" value={detectorRanks.isolation_forest == null ? 'Not scored yet' : `${num(detectorRanks.isolation_forest).toFixed(1)}th percentile`}/><Stat label="Local Outlier Factor rank" value={detectorRanks.local_outlier_factor == null ? 'Not scored yet' : `${num(detectorRanks.local_outlier_factor).toFixed(1)}th percentile`}/><Stat label="Ensemble threshold" value={`${num(request.threshold_percentile ?? 5)}th calibration percentile`}/><Stat label="Training source" value={String(payload.training_source || 'Accepted live requests and successful TOTP verification')}/></div></Panel><Panel title="Live enforcement boundary" detail="The model can hold one sensitive write; deterministic policy controls session-level outcomes."><div className="model-boundary"><strong>What it can do</strong><p>Pause a high-sensitivity write before its route runs, require fresh TOTP, then allow one retry of that same action.</p><strong>What it cannot do</strong><p>It cannot independently allow ordinary requests, restrict routes, or revoke sessions. Those outcomes remain with the evidence-aware policy.</p><strong>Validation caveat</strong><p>{String(payload.live_accuracy_note || 'Detection quality and false-challenge rate are unknown without labeled web-session evaluation. The IAM-UEBA proxy threshold is an experimental trigger only.')}</p></div></Panel></div>
      <Panel title="Feature inputs" detail="Coarse, numeric feature vector; full route, username, IP address, and User-Agent are not stored in the model row."><div className="feature-chips">{asArray<string>(payload.feature_names).map(feature=><span key={feature}>{feature}</span>)}</div></Panel>
      <Panel title="Offline research track" detail="LANL model results are a separate enterprise-authentication experiment and do not validate browser-session accuracy."><div className="feature-chips">{asArray<string>(payload.research_candidates).map(candidate=><span key={candidate}>{candidate}</span>)}</div><p className="data-source-note">{String(payload.research_dataset || '')}. {String(payload.research_evaluation || '')}</p><a className="inline-link" href="/research" onClick={event=>{event.preventDefault();window.history.pushState({},'','/research');window.dispatchEvent(new PopStateEvent('popstate'));}}>Open offline research evaluation ↗</a></Panel></>;
  }

  if (page === 'policy') {
    const weightTotal = Object.values(draft.weights).reduce((sum, value) => sum + Number(value || 0), 0);
    const labels: Record<string, string> = { ip: 'Network address', browser: 'Browser family', operating_system: 'Operating system', transport: 'HTTP / HTTPS' };
    const setWeight = (key: string, value: number) => setDraft(current => ({ ...current, weights: { ...current.weights, [key]: value } }));
    const setRule = (index: number, key: keyof RouteRule, value: string) => setDraft(current => ({ ...current, route_rules: current.route_rules.map((rule, ruleIndex) => ruleIndex === index ? { ...rule, [key]: value } : rule) }));
    return <><Heading eyebrow="PERSISTENT ENFORCEMENT CONFIGURATION" title="Risk policy" detail="The drift score is calculated from each request. Saved thresholds and signal weights are loaded by the backend for every request in this organization." action={<button className="button button-primary" disabled={busy || Math.abs(weightTotal - 1) > 0.0001 || draft.allow_below >= draft.step_up_below} onClick={() => onSavePolicy(draft)}>{busy ? 'Saving…' : 'Save policy'}</button>}/>
      {notice && <div className="data-notice" role="status">{notice}</div>}
      <div className="data-notice" role="status"><strong>Policy storage:</strong> saved per organization in the configured application database{typeof payload.updated_at === 'number' ? ` · Last saved ${fmt(payload.updated_at)}` : ''}. These values are read by live request evaluation; they are not presentation-only settings.</div>
      <div className="data-two-column"><Panel title="Decision thresholds" detail="The drift score is a policy input. Evidence provenance, freshness, and route sensitivity can change the final outcome."><div className="policy-input-grid"><label>Allow below<input type="number" min="0" max="1" step="0.01" value={draft.allow_below} onChange={event => setDraft({ ...draft, allow_below: Number(event.target.value) })}/></label><label>Step-up threshold<input type="number" min="0.01" max="1" step="0.01" value={draft.step_up_below} onChange={event => setDraft({ ...draft, step_up_below: Number(event.target.value) })}/></label></div><div className="policy-steps"><div><b>ALLOW</b><span>Score &lt; {draft.allow_below.toFixed(2)} if evidence supports it</span></div><div><b>STEP-UP</b><span>{draft.allow_below.toFixed(2)} ≤ score &lt; {draft.step_up_below.toFixed(2)}</span></div><div><b>REVOKE</b><span>Score ≥ {draft.step_up_below.toFixed(2)} plus a changed validated strong signal</span></div><div><b>RESTRICT</b><span>Critical action with missing or stale required evidence</span></div></div></Panel>
        <Panel title="Signal weights" detail={`Must total 100%. Current total: ${Math.round(weightTotal * 100)}%.`}><div className="weight-editor">{Object.entries(draft.weights).map(([key, value]) => <label key={key}><span>{labels[key] || key}</span><input type="number" min="0" max="1" step="0.01" value={value} onChange={event => setWeight(key, Number(event.target.value))}/><small>{pct(value)}</small></label>)}</div>{Math.abs(weightTotal - 1) > 0.0001 && <p className="error-text">Adjust weights so they add up to 100% before saving.</p>}</Panel></div>
      <Panel title="Route sensitivity rules" detail="The most specific matching method and path prefix sets sensitivity for this console. Read routes can be lowered or raised; built-in write and critical-action floors cannot be lowered. Integrated host apps define their own sensitivity callback.">
        <div className="weight-editor route-rule-editor">{draft.route_rules.map((rule, index) => <div className="policy-input-grid route-rule-row" key={`${rule.method}-${rule.path_prefix}-${index}`}><label>HTTP method<select value={rule.method} onChange={event => setRule(index, 'method', event.target.value)}>{['*','GET','POST','PUT','PATCH','DELETE'].map(method => <option key={method}>{method}</option>)}</select></label><label>Path prefix<input value={rule.path_prefix} maxLength={160} placeholder="/api/reports" onChange={event => setRule(index, 'path_prefix', event.target.value)}/></label><label>Sensitivity<select value={rule.sensitivity} onChange={event => setRule(index, 'sensitivity', event.target.value)}>{['low','normal','high','critical'].map(level => <option key={level}>{level}</option>)}</select></label><button className="button button-danger" type="button" onClick={() => setDraft(current => ({ ...current, route_rules: current.route_rules.filter((_, ruleIndex) => ruleIndex !== index) }))}>Remove</button></div>)}
          <button className="button button-secondary" type="button" disabled={draft.route_rules.length >= 50} onClick={() => setDraft(current => ({ ...current, route_rules: [...current.route_rules, { method: 'POST', path_prefix: '/api/sensitive-action', sensitivity: 'critical' }] }))}>Add route rule</button>
        </div>
        {draft.route_rules.length === 0 && <p className="data-source-note">No custom rules are set. Read requests use normal sensitivity; write requests default to high, with sensitive built-in actions at critical.</p>}
      </Panel>
      <p className="data-source-note">Saving policy requires a recent authenticator check. The drift score is computed from the signals observed on each request using these weights; thresholds map that score to a policy outcome. Updates are recorded in the event timeline and are isolated to the signed-in organization.</p></>;
  }

  return <><Heading eyebrow="SESSION INTEGRITY" title="Session overview" detail="The overview is provided by the live dashboard endpoint."/><Panel title="No overview data"><Empty>Refresh the session view.</Empty></Panel></>;
}

function Kpi({ label, value, detail, tone = '' }: { label: string; value: ReactNode; detail: string; tone?: string }) { return <article className={`metric-card data-kpi ${tone}`}><div className="metric-top"><span>{label}</span></div><div className="metric-value">{value}</div><p>{detail}</p></article>; }
function Stat({ label, value }: { label: string; value: ReactNode }) { return <div className="stat-row"><span>{label}</span><strong>{value}</strong></div>; }
function eventSummary(item: EventRecord) {
  const changes = item.detail && Array.isArray(item.detail.changes) ? item.detail.changes.join(', ') : '';
  if (typeof item.detail?.dataset_model_score === 'number') {
    const reference = item.detail.dataset_reference_threshold_exceeded === true ? 'above' : 'at or below';
    return `Policy ${String(item.detail.policy_decision || item.decision || 'not recorded')}; IAM-UEBA mismatch-proxy score ${(Number(item.detail.dataset_model_score) * 100).toFixed(1)}/100 (${reference} its dataset reference threshold; a crossing can hold a sensitive write)`;
  }
  if (item.detail?.ml_anomalous === true) {
    return `Advisory IF + LOF anomaly flag (ensemble rank ${String(item.detail.ml_percentile ?? 'not available')}th percentile); authorization decision was ${String(item.detail.policy_decision || item.decision || 'not recorded')}`;
  }
  if (typeof item.detail?.policy_decision === 'string' && typeof item.detail?.ml_status === 'string') {
    return `Deterministic policy: ${item.detail.policy_decision}; live model: ${item.detail.ml_status}${item.detail.ml_percentile == null ? '' : ` · ${String(item.detail.ml_percentile)}th percentile`}`;
  }
  if (changes) return `Changed observed signals: ${changes}`;
  if (Array.isArray(item.detail?.signals)) return 'Context recorded from the authenticated request';
  return item.detail && Object.keys(item.detail).length ? JSON.stringify(item.detail) : 'No additional event detail';
}
