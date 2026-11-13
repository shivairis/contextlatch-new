import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { DataPage, PAGE_META, PageKey } from './DataPages';
import { ArrowRight, BarChart3, Building2, Cpu, FileText, Globe, Info, LayoutDashboard, List, Moon, ShieldCheck, Sun, Users, X, type LucideIcon } from 'lucide-react';

type Signal = { key: string; label: string; baseline: string; current: string; weight: number; changed: boolean; contribution: number };
type EventItem = { event_id: number; created_at: number; event_type: string; decision: string | null; score: number | null; detail: Record<string, unknown> };
type ML = { status: string; model: string; sample_count: number; minimum_samples: number; percentile: number | null; detector_percentiles?: { isolation_forest: number; local_outlier_factor: number } | null; anomalous: boolean; source: string; policy_decision?: string };
type Evidence = { name: string; value: string | number | null; source: string; freshness: string; validated: boolean; limitation?: string; reason?: string };
type DatasetModel = { status: string; model?: string; score: number | null; reference_threshold?: number | null; reference_threshold_exceeded: boolean | null; prior_sessions_used?: number; interpretation?: string };
type Result = { decision: string; policy_decision: string; evidence_policy_decision?: string; evidence_policy_version?: string; reason_codes?: string[]; sensitivity?: string; evidence?: Evidence[]; risk: string; score: number; changes: string[]; signals: Signal[]; current: Record<string, string>; baseline_captured_at: number; ml: ML; dataset_model: DatasetModel };
type ControlledAttackRun = { title: string; created_at: number; decision: string; enforcement: string; http_status: number; route_ran: boolean; policy_score: number; reason_codes: string[]; signal_deltas?: { name: string; before: string | null; after: string | null; changed: boolean; source: string; freshness: string; weight: number }[]; live_model: ML; dataset_model: DatasetModel; model_hold: boolean; warning: string; actual_session_unchanged: boolean };
type Snapshot = { account: string; storage_engine?: string; csrf_token: string; session_status: string; step_up_close_count?: number; result: Result; latest_attack_lab_run?: ControlledAttackRun | null; policy: { allow_below: number; step_up_below: number; weights: Record<string, number> }; events: EventItem[] };
type DemoInfo = { username: string; totp_seed?: string; totp_seed_available: boolean };

class ApiError extends Error {
  code: string;
  status: number;
  holdId: string;
  constructor(message: string, code = '', status = 0, holdId = '') { super(message); this.code = code; this.status = status; this.holdId = holdId; }
}

const pageFromPath = (): PageKey => {
  const candidate = window.location.pathname.replace(/^\/+|\/+$/g, '') as PageKey;
  return candidate in PAGE_META ? candidate : 'overview';
};

async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  // State-changing and authenticated calls must always carry the browser's
  // same-origin session cookie, including the immediate post-MFA handoff.
  const response = await fetch(path, { ...init, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', ...(init.headers || {}) }, cache: 'no-store' });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = payload.detail;
    const message = typeof detail === 'string' ? detail : detail?.message || `Request failed (${response.status})`;
    throw new ApiError(message, typeof detail === 'object' ? detail?.code || '' : '', response.status,
      typeof detail === 'object' ? detail?.hold_id || '' : '');
  }
  return payload as T;
}

function webauthnBytes(value: string): Uint8Array {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64 + '='.repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(raw, character => character.charCodeAt(0));
}

function webauthnRequestOptions(options: Record<string, any>): PublicKeyCredentialRequestOptions {
  return {
    ...options,
    challenge: webauthnBytes(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((item: Record<string, any>) => ({ ...item, id: webauthnBytes(item.id) })),
  } as PublicKeyCredentialRequestOptions;
}

function webauthnCreationOptions(options: Record<string, any>): PublicKeyCredentialCreationOptions {
  return {
    ...options,
    challenge: webauthnBytes(options.challenge),
    user: { ...options.user, id: webauthnBytes(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((item: Record<string, any>) => ({ ...item, id: webauthnBytes(item.id) })),
  } as unknown as PublicKeyCredentialCreationOptions;
}

function serializeAssertion(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAssertionResponse;
  const encode = (buffer: ArrayBuffer) => {
    let binary = '';
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };
  return {
    id: credential.id, rawId: encode(credential.rawId), type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: encode(response.clientDataJSON),
      authenticatorData: encode(response.authenticatorData),
      signature: encode(response.signature),
      userHandle: response.userHandle ? encode(response.userHandle) : null,
    },
  };
}

function serializeAttestation(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAttestationResponse;
  const encode = (buffer: ArrayBuffer) => {
    let binary = '';
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };
  return {
    id: credential.id, rawId: encode(credential.rawId), type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: { clientDataJSON: encode(response.clientDataJSON), attestationObject: encode(response.attestationObject), transports: response.getTransports?.() || [] },
  };
}

const iconMap: Record<string, LucideIcon> = {
  overview: LayoutDashboard, context: Globe, analytics: Globe, events: List, model: Cpu,
  sessions: Users, organization: Building2,
  operations: BarChart3, research: FileText, policy: FileText, shield: ShieldCheck,
  arrow: ArrowRight, close: X, 'theme-dark': Moon, 'theme-light': Sun, info: Info, agent: ShieldCheck,
};
const icon = (name: string) => {
  const Icon = iconMap[name] || Info;
  return <Icon size={18} strokeWidth={1.8} aria-hidden="true"/>;
};

function App() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [stage, setStage] = useState<'loading' | 'password' | 'totp' | 'enroll' | 'dashboard' | 'handoff-error'>('loading');
  const [csrf, setCsrf] = useState('');
  const [password, setPassword] = useState('');
  const [username, setUsername] = useState('');
  const [tenantId, setTenantId] = useState(() => {
    try {
      const stored = localStorage.getItem('contextlatch-tenant-id');
      // A stored value is authoritative even when empty: a cleared field must
      // stay cleared instead of snapping back to the demo tenant on reload.
      return stored === null ? 'demo' : stored;
    }
    catch { return 'demo'; }
  });
  const [totpSecret, setTotpSecret] = useState('');
  const [code, setCode] = useState('');
  const [challenge, setChallenge] = useState(false);
  const [stepUpRequired, setStepUpRequired] = useState(false);
  const [stepUpCloseCount, setStepUpCloseCount] = useState(0);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [activePage, setActivePage] = useState<PageKey>(pageFromPath);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    try {
      const saved = localStorage.getItem('contextlatch-theme');
      if (saved === 'dark' || saved === 'light') return saved;
      return 'light';
    } catch { return 'light'; }
  });
  const [serviceStatus, setServiceStatus] = useState<'checking' | 'online' | 'offline'>('checking');
  const runtimeLabel = ['localhost', '127.0.0.1'].includes(window.location.hostname)
    ? 'Local evaluation'
    : 'Hosted deployment';
  const [pageData, setPageData] = useState<unknown>(null);
  const [pageError, setPageError] = useState('');
  const [pageNotice, setPageNotice] = useState('');
  const [pageRevision, setPageRevision] = useState(0);
  const pendingMfaAction = useRef<null | (() => Promise<void>)>(null);
  const actionHoldId = useRef('');

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('contextlatch-theme', theme); } catch { /* Theme still works for this tab. */ }
  }, [theme]);

  useEffect(() => {
    try { localStorage.setItem('contextlatch-tenant-id', tenantId); }
    catch { /* Organization ID remains editable in this tab. */ }
  }, [tenantId]);

  useEffect(() => {
    let active = true;
    const checkService = async () => {
      try {
        const response = await fetch('/api/health', { cache: 'no-store', credentials: 'same-origin' });
        const health = response.ok ? await response.json() : null;
        if (active) setServiceStatus(health?.status === 'ok' ? 'online' : 'offline');
      } catch {
        if (active) setServiceStatus('offline');
      }
    };
    void checkService();
    const timer = window.setInterval(() => { void checkService(); }, 30000);
    return () => { active = false; window.clearInterval(timer); };
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault(); setPaletteOpen(value => !value);
      } else if (event.key === 'Escape') setPaletteOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const loadDashboard = useCallback(async (path = '/api/dashboard', showHandoffError = false) => {
    try {
      const data = await api<Snapshot>(path);
      setSnapshot(data); setCsrf(data.csrf_token); setError(''); setStage('dashboard');
      const required = data.session_status === 'step_up_required' || data.result.decision === 'STEP_UP';
      setStepUpRequired(required);
      setStepUpCloseCount(data.step_up_close_count || 0);
      if (required) setChallenge(true);
    } catch (err) {
      setSnapshot(null);
      setStepUpRequired(false);
      setStepUpCloseCount(0);
      const message = err instanceof Error ? err.message : 'Could not load the session.';
      if (showHandoffError) {
        setError(`Your authenticator code was accepted, but the new session could not be loaded: ${message}`);
        setStage('handoff-error');
      } else if (message === 'Sign-in required.') {
        setError('');
        setStage(current => current === 'totp' || current === 'enroll' ? current : 'password');
      } else {
        setError(message);
        setStage(current => current === 'totp' || current === 'enroll' ? current : 'password');
      }
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
    void api<DemoInfo>('/api/demo-info')
      .then(info => {
        // Only prefill the local demo account. In a hosted deployment the
        // server username is an environment credential, not the organization
        // account the visitor is about to sign in with, so it must never
        // replace what the user typed or an empty field.
        const isLocalDemo = info.totp_seed_available === true;
        setUsername(current => (isLocalDemo && (current === '' || current === 'admin')) ? info.username : current);
      })
      .catch(() => undefined);
  }, [loadDashboard]);

  useEffect(() => {
    // Initialize ContextLatch sensor only when the browser has the console helper and a live session exists.
    const sensor = (typeof window !== 'undefined') ? (window as any).ContextLatchSensor : undefined;
    if (sensor && typeof sensor.init === 'function' && (stage === 'dashboard' || stage === 'handoff-error')) {
      fetch('/api/sensor/register', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fingerprint: 'console', hmac: '', data: {} })
      })
      .then(r => r.json())
      .then(data => {
        if (data.session_key) {
          sensor.init({ sessionKey: data.session_key });
        }
      })
      .catch(() => undefined);
    }
  }, [stage]);

  useEffect(() => {
    const onPopState = () => { setActivePage(pageFromPath()); setPageData(null); setPageError(''); setPageNotice(''); };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = (page: PageKey) => {
    const path = page === 'overview' ? '/' : `/${page}`;
    if (window.location.pathname !== path) window.history.pushState({}, '', path);
    setActivePage(page); setPageData(null); setPageError(''); setPageNotice(''); window.scrollTo(0, 0);
  };

  useEffect(() => {
    if (stage !== 'dashboard' || activePage === 'overview') return;
    let cancelled = false;
    setPageError('');
    void api(PAGE_META[activePage].endpoint)
      .then(data => { if (!cancelled) setPageData(data); })
      .catch(err => {
        if (cancelled) return;
        const message = err instanceof Error ? err.message : 'Could not load this page.';
        setPageData(null);
        if (err instanceof ApiError && (err.status === 401 || err.code === 'SESSION_REVOKED' || err.code === 'SIGN_IN_REQUIRED')) {
          setPageError('');
          setStage('password');
          return;
        }
        setPageError(message);
        if (err instanceof ApiError && err.code === 'STEP_UP_REQUIRED') setChallenge(true);
      });
    return () => { cancelled = true; };
  }, [stage, activePage, pageRevision]);

  const runSensitiveAction = async (action: () => Promise<void>) => {
    setBusy(true); setPageNotice(''); setPageError('');
    try { await action(); }
    catch (err) {
      const message = err instanceof Error ? err.message : 'The requested change failed.';
      if (err instanceof ApiError && err.code === 'SENSITIVE_ACTION_HELD') {
        actionHoldId.current = err.holdId;
        pendingMfaAction.current = action;
        setPageNotice('The model placed this sensitive operation on a temporary hold. Verify with TOTP, then the same operation will retry once.');
        setError(''); setChallenge(true);
      } else if (err instanceof ApiError && (err.code === 'RECENT_MFA_REQUIRED' || err.code === 'STEP_UP_REQUIRED')) {
        if (err.code === 'STEP_UP_REQUIRED') setStepUpRequired(true);
        pendingMfaAction.current = action;
        setPageNotice(err.code === 'STEP_UP_REQUIRED' ? 'Context changed. Verify your identity before this page action can continue.' : 'Confirm your identity with a fresh authenticator code to finish this change.');
        setError(''); setChallenge(true);
      } else {
        setPageError(message);
        if (err instanceof ApiError && err.code === 'SESSION_REVOKED') setStage('password');
      }
    } finally { setBusy(false); }
  };

  const revokeSession = (sessionRef: string) => runSensitiveAction(async () => {
    const result = await api<{ revoked: boolean; current_session: boolean }>(`/api/sessions/${sessionRef}/revoke`, { method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: '{}' });
    setPageNotice(result.current_session ? 'This session was revoked.' : 'The selected session was revoked in SQLite.');
    setPageRevision(value => value + 1);
    if (result.current_session) setStage('password');
  });

  const savePolicy = (policy: { allow_below: number; step_up_below: number; weights: Record<string, number>; route_rules: { method: string; path_prefix: string; sensitivity: string }[] }) => runSensitiveAction(async () => {
    const result = await api('/api/policy', { method: 'PUT', headers: { 'X-CSRF-Token': csrf }, body: JSON.stringify(policy) });
    setPageNotice('Policy saved for this organization and recorded in the audit timeline.');
    setPageData(result); setPageRevision(value => value + 1);
  });


  useEffect(() => {
    if (stage !== 'dashboard') return;
    const timer = window.setInterval(() => { void loadDashboard('/api/session/check'); }, 10000);
    return () => window.clearInterval(timer);
  }, [stage, loadDashboard]);

  const submitPassword = async (event: FormEvent) => {
    event.preventDefault(); setError(''); setBusy(true);
    try {
      const result = await api<{ requires_totp: boolean; requires_totp_enrollment?: boolean; totp_secret?: string; csrf_token: string }>('/api/auth/password', { method: 'POST', body: JSON.stringify({ username, password, tenant_id: tenantId }) });
      setCsrf(result.csrf_token); setStage(result.requires_totp_enrollment ? 'enroll' : 'totp');
      setTotpSecret(result.totp_secret || ''); setPassword('');
    } catch (err) { setError(err instanceof Error ? err.message : 'Sign-in failed.'); }
    finally { setBusy(false); }
  };

  const signInWithPasskey = async () => {
    setError(''); setBusy(true);
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) throw new Error('This browser does not support device passkeys. Use password and authenticator instead.');
      const options = await api<Record<string, any>>('/api/auth/passkey/options', {
        method: 'POST', body: JSON.stringify({ username, tenant_id: tenantId }),
      });
      const assertion = await navigator.credentials.get({ publicKey: webauthnRequestOptions(options) });
      if (!(assertion instanceof PublicKeyCredential)) throw new Error('Passkey sign-in was cancelled. You can still use password and authenticator.');
      const result = await api<{ authenticated: boolean; csrf_token: string }>('/api/auth/passkey/verify', {
        method: 'POST', body: JSON.stringify({ credential: serializeAssertion(assertion) }),
      });
      setCsrf(result.csrf_token); setPassword(''); setCode('');
      if ((window as any).ContextLatchSensor) {
        void fetch('/api/sensor/register', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fingerprint: 'console', hmac: '', data: {} }) })
          .then(response => response.json()).then(data => { if (data.session_key) (window as any).ContextLatchSensor.init({ sessionKey: data.session_key }); });
      }
      await loadDashboard('/api/dashboard', true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey sign-in failed. Use password and authenticator instead.');
    } finally { setBusy(false); }
  };

  const enrollPasskey = async () => {
    setBusy(true); setPageError(''); setPageNotice('');
    try {
      if (!window.PublicKeyCredential || !navigator.credentials) throw new Error('This browser does not support device passkeys.');
      const options = await api<Record<string, any>>('/api/auth/passkey/register/options', {
        method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: '{}',
      });
      const created = await navigator.credentials.create({ publicKey: webauthnCreationOptions(options) });
      if (!(created instanceof PublicKeyCredential)) throw new Error('Passkey setup was cancelled.');
      await api('/api/auth/passkey/register/verify', {
        method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: JSON.stringify({ credential: serializeAttestation(created) }),
      });
      setPageNotice('Device passkey added. Next time, enter your organization and username, then choose Use passkey.');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not add a passkey.';
      setPageError(message);
      if (err instanceof ApiError && (err.code === 'STEP_UP_REQUIRED' || err.status === 403)) setPageNotice('Verify your identity with the authenticator, then try adding the passkey again.');
    } finally { setBusy(false); }
  };

  const submitOrganization = async (event: FormEvent, values: { name: string; username: string; email: string; password: string }) => {
    event.preventDefault(); setError(''); setBusy(true);
    try {
      const result = await api<{ tenant_id: string; totp_secret: string; csrf_token: string }>('/api/orgs', {
        method: 'POST', body: JSON.stringify({ name: values.name, owner_username: values.username, owner_email: values.email, owner_password: values.password }),
      });
      setTenantId(result.tenant_id); setUsername(values.username); setCsrf(result.csrf_token); setTotpSecret(result.totp_secret); setCode(''); setStage('enroll');
    } catch (err) { setError(err instanceof Error ? err.message : 'Organization setup failed.'); }
    finally { setBusy(false); }
  };

  const submitCode = async (event: FormEvent) => {
    event.preventDefault(); setError(''); setBusy(true);
    try {
      if (stage === 'totp' || stage === 'enroll') {
        const result = await api<{ authenticated: boolean; csrf_token: string }>('/api/auth/verify', { method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: JSON.stringify({ code }) });
        setCsrf(result.csrf_token); setCode(''); 
        // Re-initialize sensor with new session
        if (typeof window !== 'undefined' && (window as any).ContextLatchSensor) {
          fetch('/api/sensor/register', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ fingerprint: 'console', hmac: '', data: {} })
          })
          .then(r => r.json())
          .then(data => {
            if (data.session_key) {
              (window as any).ContextLatchSensor.init({ sessionKey: data.session_key });
              console.log('ContextLatch sensor re-initialized after TOTP');
            }
          })
          .catch(e => console.warn('Could not re-initialize ContextLatch sensor:', e));
        }
        await loadDashboard('/api/dashboard', true);
      } else {
        await api('/api/session/verify', { method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: JSON.stringify({ code, ...(actionHoldId.current ? { hold_id: actionHoldId.current } : {}) }) });
        setCode(''); setChallenge(false); setStepUpRequired(false); setStepUpCloseCount(0);
        const pendingAction = pendingMfaAction.current; pendingMfaAction.current = null;
        if (pendingAction) await pendingAction();
        setPageRevision(value => value + 1); await loadDashboard();
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Verification failed.';
      if (stage === 'dashboard' && err instanceof ApiError && err.code === 'SESSION_REVOKED') {
        pendingMfaAction.current = null;
        setSnapshot(null); setCsrf(''); setStepUpRequired(false); setStepUpCloseCount(0); setChallenge(false); setCode('');
        setStage('password'); setError(message);
      } else if (stage === 'dashboard') { setError(message); setCode(''); setChallenge(true); }
      else setError(message);
    }
    finally { setBusy(false); }
  };

  const endSession = async () => {
    if (!csrf) return;
    setBusy(true); setError('');
    try { await api('/api/session/end', { method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: '{}' }); setSnapshot(null); setChallenge(false); setStepUpRequired(false); setStepUpCloseCount(0); setStage('password'); }
    catch (err) { setError(err instanceof Error ? err.message : 'Could not end session.'); }
    finally { setBusy(false); }
  };

  const closeChallenge = async () => {
    setError(''); setCode('');
    if (!stepUpRequired) {
      setChallenge(false);
      if (pendingMfaAction.current) {
        pendingMfaAction.current = null;
        actionHoldId.current = '';
        setPageNotice('The pending action was cancelled.');
      }
      return;
    }
    setBusy(true);
    try {
      const result = await api<{ close_attempts: number; revoked: boolean }>('/api/session/step-up/dismiss', {
        method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: '{}',
      });
      setStepUpCloseCount(result.close_attempts);
      pendingMfaAction.current = null;
      if (result.revoked) {
        pendingMfaAction.current = null;
        setSnapshot(null); setCsrf(''); setStepUpRequired(false); setStepUpCloseCount(0); setChallenge(false);
        setStage('password'); setError('Session revoked after three dismissed verification prompts. Sign in again.');
        return;
      }
      const fresh = await api<Snapshot>('/api/dashboard');
      setSnapshot(fresh); setCsrf(fresh.csrf_token); setStage('dashboard');
      setStepUpRequired(fresh.session_status === 'step_up_required');
      setStepUpCloseCount(fresh.step_up_close_count || result.close_attempts);
      setChallenge(false);
      setPageNotice(`Verification is still required. Dismissed ${result.close_attempts} of 3 times; the session remains locked until a valid code is entered. Any pending protected action was cancelled.`);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not record the dismissed verification prompt.';
      setError(message);
      setChallenge(true);
    } finally { setBusy(false); }
  };

  const requestPageVerification = () => {
    setError('');
    setPageNotice('Verify with your authenticator, then retry the organization change.');
    setChallenge(true);
  };

  const signOut = async () => {
    setBusy(true); setPageError('');
    try {
      await api('/api/auth/logout', { method: 'POST', headers: { 'X-CSRF-Token': csrf }, body: '{}' });
      setSnapshot(null); setCsrf(''); setChallenge(false); setStepUpRequired(false); setStepUpCloseCount(0); setStage('password');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Could not sign out.';
      setPageError(message);
      if (err instanceof ApiError && err.status === 401) {
        setSnapshot(null); setCsrf(''); setStepUpRequired(false); setStepUpCloseCount(0); setStage('password');
      }
    } finally { setBusy(false); }
  };

  const exportEvents = () => runSensitiveAction(async () => {
    const response = await fetch('/api/events.csv', { cache: 'no-store', credentials: 'same-origin' });
    if (response.status === 403) throw new ApiError('Verify with your authenticator before exporting the event record.', 'RECENT_MFA_REQUIRED', 403);
    if (!response.ok) throw new Error('Event export failed.');
    const blob = await response.blob(); const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'contextlatch-events.csv'; anchor.click(); URL.revokeObjectURL(url);
  });

  const exportDatabaseBackup = () => runSensitiveAction(async () => {
    const response = await fetch('/api/backup', { cache: 'no-store', credentials: 'same-origin' });
    if (response.status === 403) throw new ApiError('Verify with your authenticator before creating a database backup.', 'RECENT_MFA_REQUIRED', 403);
    if (!response.ok) throw new Error('Database backup failed. Check the local server log for details.');
    const blob = await response.blob(); const url = URL.createObjectURL(blob); const anchor = document.createElement('a'); anchor.href = url; anchor.download = 'contextlatch-backup.sqlite3'; anchor.click(); URL.revokeObjectURL(url);
    setPageNotice('An integrity-checked SQLite backup was downloaded. Keep it private; it contains sensitive account, session, and audit data, and may include unused legacy model rows from an older version.');
  });

  if (stage === 'loading') return <div className="loading-screen"><div className="skeleton-brand"/><div className="skeleton-line wide"/><div className="skeleton-line"/><div className="skeleton-block" aria-label="Loading ContextLatch"/></div>;
  if (stage === 'handoff-error') return <div className="loading-screen"><section className="handoff-error" role="alert"><div className="brand-mark">C</div><h1>Sign-in completed, session not restored</h1><p>{error}</p><p>The server accepted the authenticator step, but this browser did not receive a usable session. Retry once; if it still fails, return to sign-in and keep the same host and scheme: <code>{window.location.origin}</code>.</p><div><button className="button button-primary" onClick={() => void loadDashboard('/api/dashboard', true)}>Retry session check</button><button className="button button-secondary" onClick={() => { setError(''); setCode(''); setStage('password'); }}>Return to sign-in</button></div></section></div>;
  if (stage === 'password' || stage === 'totp' || stage === 'enroll') return <Login stage={stage} password={password} setPassword={setPassword} username={username} setUsername={setUsername} code={code} setCode={setCode} tenantId={tenantId} setTenantId={setTenantId} totpSecret={totpSecret} onPassword={submitPassword} onCode={submitCode} onPasskey={signInWithPasskey} onOrganization={submitOrganization} busy={busy} error={error} theme={theme} onToggleTheme={() => setTheme(current => current === 'light' ? 'dark' : 'light')} />;
  if (!snapshot) return <div className="loading-screen">Session unavailable. <button className="button button-secondary" onClick={() => setStage('password')}>Sign in</button></div>;

  const result = snapshot.result;
  const datasetModel = result.dataset_model;
  const controlledAttackRun = snapshot.latest_attack_lab_run;
  const modelLoaded = datasetModel?.status === 'scored';
  const modelHoldArmed = modelLoaded && datasetModel.reference_threshold_exceeded === true;
  const pageGuides: Record<Exclude<PageKey, 'overview'>, { title: string; body: string; source: string }> = {
    sessions: { title: 'What this page shows', body: 'A session is the host app’s authenticated browser state. ContextLatch compares each protected request with a baseline captured after password and authenticator verification. Revocation invalidates the host session; hashed references shown here are not credentials.', source: 'Source: current account session records in the configured data store.' },
    evidence: { title: 'Evidence quality changes the response', body: 'The policy records whether a request value was observed by the server, asserted by the client, derived from a trusted proxy, inferred by a lookup, stale, or unavailable. Route sensitivity determines whether uncertainty leads to verification or an action restriction.', source: 'The shared engine records a policy version, sensitivity, and reason codes. It does not create numerical confidence scores.' },
    events: { title: 'How to read the timeline', body: 'Each row is an event the backend actually recorded, such as an authentication step, policy decision, middleware evaluation, or session action. An empty result means there are no matching stored events—not that incidents were hidden.', source: 'Source: persisted audit events for this account.' },
    analytics: { title: 'How to read these metrics', body: 'Counts group recorded service events by date and decision. They describe this service’s operation; they are not attack counts, prevention rates, or model-accuracy measurements.', source: 'Source: aggregates computed from the stored audit history.' },
    model: { title: 'How live anomaly scoring works', body: 'Isolation Forest and Local Outlier Factor score coarse numeric features against an account profile built from distinct, actual requests accepted by the evidence-aware policy and successful authenticator checks. The score is advisory-only and does not alter authorization.', source: 'Experimental only: no labeled browser-session evaluation establishes effectiveness, accuracy, or false-challenge rate.' },
    policy: { title: 'How policy makes a decision', body: 'Changed configured signals contribute to a drift score, then provenance, freshness, and route sensitivity qualify the response. Weak client signals cannot revoke by themselves; critical actions can be restricted when required evidence is missing or stale. Thresholds are editable policy settings, not thresholds learned from research.', source: 'Changes are persisted by the service and require a recent authenticator check.' },
    organization: { title: 'One console for the organization portfolio', body: 'Business units group registered websites under the signed-in organization. Each site has its own server credential, decision feed, and versioned control state. A site is considered connected only after its host adapter reports in.', source: 'Site controls remain pending until the website acknowledges enforcement. A registry entry by itself does not protect a website.' },
  };
  return <div className="app-shell">
    <aside className="sidebar">
      <a className="brand" aria-label="ContextLatch home" href="/" onClick={event => { event.preventDefault(); navigate('overview'); }}><span className="brand-mark" aria-hidden="true">C</span><span className="brand-name">Context<span>Latch</span></span></a>
      <div className="side-caption">SECURITY CONSOLE</div>
      <nav className="side-nav" aria-label="Workspace navigation">
        {([['overview','Overview'],['organization','Organization'],['sessions','Sessions'],['evidence','Evidence & provenance'],['events','Event timeline'],['analytics','Analytics'],['model','Live ML model'],['policy','Risk policy']] as [PageKey,string][]).map(([key,label]) => <a key={key} className={activePage===key?'selected':''} aria-label={label} aria-current={activePage===key?'page':undefined} title={label} href={key==='overview'?'/':`/${key}`} onClick={event=>{event.preventDefault();navigate(key);}}>{icon(key)}<span>{label}</span>{key==='events'&&<span className="nav-count">{snapshot.events.length}</span>}</a>)}
      </nav>
      <div className="sidebar-bottom"><div className="env-card"><span className="env-dot"/><div><strong>{runtimeLabel}</strong><small>Live requests · {snapshot.storage_engine || 'configured storage'}</small></div></div><div className="account-row"><div className="avatar" aria-hidden="true">{snapshot.account.slice(0,1).toUpperCase()}</div><div><strong>{snapshot.account}</strong><small>Authenticated account</small></div><button type="button" title="Sign out" aria-label="Sign out" onClick={()=>void signOut()} disabled={busy}>↗</button></div></div>
    </aside>
    <main className="main-area">
      <header className="topbar"><div className="crumb">Workspace <span>/</span> <b>{PAGE_META[activePage].title}</b></div><div className="topbar-right"><button className="theme-toggle" type="button" title={`Switch to ${theme === 'light' ? 'dark' : 'light'} appearance`} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} appearance`} onClick={() => setTheme(current => current === 'light' ? 'dark' : 'light')}>{icon(theme === 'light' ? 'theme-dark' : 'theme-light')}<span>{theme === 'light' ? 'Dark appearance' : 'Light appearance'}</span></button><span className={`status-chip service-${serviceStatus}`} role="status" aria-live="polite" title="Live result from the backend health endpoint"><i/> {serviceStatus === 'online' ? 'SERVICE ONLINE' : serviceStatus === 'offline' ? 'SERVICE UNAVAILABLE' : 'CHECKING SERVICE'}</span></div></header>
      <div className="content" id="overview">
        {pageError && <div className="data-error" role="alert"><strong>Action needs attention</strong><span>{pageError}</span></div>}
        {activePage === 'overview' ? <>
        <section className="page-heading"><div><div className="eyebrow"><span className="eyebrow-mark"/> APPLICATION-LAYER SESSION DEFENSE</div><h1>Session overview</h1><p>Live request context, server-side policy, and the decision for this request.</p></div><div className="heading-actions"><span className={`active-chip ${stepUpRequired?'step-up':''}`}><i/> {stepUpRequired?'VERIFICATION REQUIRED':'SESSION ACTIVE'}</span><button className="button button-primary" onClick={()=>{setChallenge(true);setError('');}}>Verify identity</button><button className="button button-secondary" onClick={()=>void enrollPasskey()} disabled={busy}>Add device passkey</button><button className="button button-secondary" onClick={()=>void exportEvents()}>Export evidence <span>↓</span></button><button className="button button-secondary" title="Requires recent authenticator verification. The backup contains sensitive local account and session data." onClick={()=>void exportDatabaseBackup()}>Backup database <span>↓</span></button><button className="button button-quiet" onClick={()=>void endSession()} disabled={busy}>End session</button></div></section>
        <p className="data-source-note">Database backups contain sensitive local account, session, and audit data; an older database may also contain unused model observations. Store backups securely and do not share them.</p>

        <section className={`decision-banner ${result.decision.toLowerCase()}`} aria-live="polite"><div className="decision-icon">{icon('shield')}</div><div><div className="banner-label">LIVE POLICY DECISION <span>·</span> {result.decision.replace('_',' ')}</div><strong>{result.decision==='ALLOW'?'Request context matches policy':result.decision==='STEP_UP'?'Additional verification required':result.decision==='RESTRICT'?'Sensitive action restricted':'Session revoked'}</strong><p>{result.changes.length?`Changed observed signals: ${result.changes.join(', ')}.`:'No configured context signal changed from this session baseline.'} Evidence policy: {(result.reason_codes||[]).join(', ')||'no escalation reason'}. This is the actual request received by the local API; it is not generated demo telemetry.</p>{result.ml.anomalous&&<div className="research-note"><b>Advisory model flag</b><span>IF + LOF ranked this request at the {result.ml.percentile ?? '—'}th percentile. This experimental score is for review and did not change the authorization decision.</span></div>}</div><span className="decision-pill">{result.risk} RISK</span></section>
        {controlledAttackRun && <section className={`decision-banner ${controlledAttackRun.enforcement === 'MODEL_HOLD' ? 'step_up' : controlledAttackRun.enforcement.toLowerCase()}`} aria-live="polite"><div className="decision-icon">{icon('shield')}</div><div><div className="banner-label">CONTROLLED ATTACK-LAB RUN · SIMULATED ENFORCEMENT</div><strong>{controlledAttackRun.title}: {controlledAttackRun.enforcement} · HTTP {controlledAttackRun.http_status}</strong><p>Shared policy score {controlledAttackRun.policy_score.toFixed(2)}; reasons: {controlledAttackRun.reason_codes.join(', ') || 'no escalation reason'}. Protected fixture route {controlledAttackRun.route_ran ? 'ran' : 'was blocked'}. The account/session was not changed.</p><div className="research-note"><b>Model response</b><span>IF + LOF: {controlledAttackRun.live_model.status}{controlledAttackRun.live_model.percentile == null ? '' : ` · ${controlledAttackRun.live_model.percentile}th percentile`}; IAM-UEBA proxy score: {controlledAttackRun.dataset_model.score == null ? 'unavailable' : (controlledAttackRun.dataset_model.score * 100).toFixed(1)} / 100{controlledAttackRun.model_hold ? ' · simulated MFA hold triggered' : ' · model did not independently trigger a hold'}.</span></div><p>{controlledAttackRun.warning}</p></div><div className="heading-actions"><a className="button button-secondary" href="/attack-lab/">Run another scenario</a><button className="button button-secondary" onClick={()=>navigate('model')}>View model output</button></div></section>}

        {controlledAttackRun && <p className="data-source-note"><strong>Latest simulated signal diff:</strong> {controlledAttackRun.signal_deltas?.filter(signal => signal.changed).map(signal => `${signal.name}: ${signal.before ?? 'unavailable'} → ${signal.after ?? 'unavailable'}`).join(' · ') || 'No configured signals changed'}. This is isolated test input, not a live request.</p>}

        <section className="metric-grid" aria-label="Current risk summary">
          <article className="metric-card decision-metric"><div className="metric-top"><span>CURRENT DECISION</span>{icon('shield')}</div><div className={`metric-value ${result.decision.toLowerCase()}`}>{result.decision.replace('_',' ')}</div><p>{result.decision==='ALLOW'?'Request permitted by current policy':result.decision==='STEP_UP'?'Protected data held until verification':result.decision==='RESTRICT'?'This sensitive action is blocked':'Server-side session revoked'}</p></article>
          <article className="metric-card"><div className="metric-top"><span>RISK CLASS</span><span className={`risk-dot ${result.risk.toLowerCase()}`}/></div><div className="metric-value">{result.risk}</div><p>Based on observed context drift</p><div className="metric-foot"><span className="meter"><i style={{width:`${Math.min(result.score*100,100)}%`}}/></span><b>{Math.round(result.score*100)} / 100</b></div></article>
          <article className="metric-card score-card"><div className="metric-top"><span>CONTEXT DRIFT</span>{icon('context')}</div><div className="metric-value">{result.score.toFixed(2)}<small> / 1.00</small></div><p>Weighted difference from login baseline; ML rank is shown separately</p><div className="metric-foot"><span>{result.signals.filter(s=>!s.changed).length} of {result.signals.length} signals match</span></div></article>
          <article className="metric-card model-metric"><div className="metric-top"><span>AI ACTION GUARD</span>{icon('model')}</div><div className={`metric-value ${modelHoldArmed?'step_up':modelLoaded?'ready':'unavailable'}`}>{!modelLoaded?'Unavailable':modelHoldArmed?'Threshold crossed':'Monitoring'}</div><p>{datasetModel?.model || 'IAM-UEBA trained model'} · session-mismatch proxy</p><div className="metric-foot"><span>{modelLoaded ? `Live proxy score ${(Number(datasetModel.score) * 100).toFixed(1)} · sensitive writes are scored separately` : 'Model unavailable; deterministic policy remains active'}</span></div></article>
        </section>

        <section className={`model-action-strip ${modelHoldArmed?'triggered':''}`} aria-live="polite"><div className="model-action-mark">{modelHoldArmed?'Ⅱ':'AI'}</div><div><div className="banner-label">TRAINED MODEL · TRANSACTION HOLD</div><strong>{modelHoldArmed?'This request crossed the model reference threshold':'The model can pause a sensitive write before it runs'}</strong><p>{modelLoaded ? `The IAM-UEBA model scored this live request against other authenticated sessions for this account. ${modelHoldArmed ? 'A high or critical write is scored again when it arrives; if that request also crosses the reference threshold, the middleware holds it for up to 10 minutes. Fresh TOTP permits one retry of that exact route.' : 'This request did not cross the source-calibrated reference threshold, so it did not trigger a hold. A qualifying write is scored independently before its route runs.'} This is a session-mismatch proxy score, not an attack probability.` : 'The trained model is unavailable on this request. Its guard fails open to the separate deterministic context policy; no model action is claimed.'}</p></div><button className="button button-secondary" onClick={()=>navigate('model')}>How the model works <span aria-hidden="true">→</span></button></section>

        <div className="content-grid">
          <section className="panel context-panel" id="context"><PanelHead kicker="OBSERVED SIGNAL COMPARISON" title="Session context" detail="Captured after password and authenticator verification; compared with this live request." />
            <div className="table-wrap"><table><thead><tr><th>REQUEST SIGNAL</th><th>LOGIN BASELINE</th><th>THIS REQUEST</th><th>DRIFT WEIGHT</th><th>STATUS</th></tr></thead><tbody>{result.signals.map(signal=><tr key={signal.key}><td><strong>{signal.label}</strong><small>Request observation</small></td><td><code>{signal.baseline||'Unavailable'}</code></td><td><code>{signal.current||'Unavailable'}</code></td><td><div className="weight-cell"><span>{Math.round(signal.weight*100)}%</span><i><b style={{width:`${signal.weight*100}%`}}/></i></div></td><td><span className={`match-pill ${signal.changed?'changed':''}`}><i/>{signal.changed?'CHANGED':'MATCH'}</span></td></tr>)}</tbody></table></div>
            <div className="privacy-note">{icon('info')}<span>IP and browser details are context signals, not proof of identity or exact location. Forwarded-IP headers are ignored unless a trusted proxy chain is deliberately configured.</span></div>
          </section>

          <section className="panel policy-panel"><PanelHead kicker="ENFORCEMENT" title="Decision policy" detail="Evidence provenance and action sensitivity qualify the value-based drift score." />
            <div className={`policy-step ${result.decision==='ALLOW'?'current':''}`}><span className="policy-number">01</span><div><strong>Allow</strong><small>Drift below {snapshot.policy.allow_below.toFixed(2)}</small></div><span className="policy-state">{result.decision==='ALLOW'?'CURRENT':''}</span></div>
            <div className={`policy-step ${result.decision==='STEP_UP'?'current':''}`}><span className="policy-number amber">02</span><div><strong>Step-up</strong><small>Context evidence or route sensitivity requires authenticator verification</small></div><span className="policy-state">{result.decision==='STEP_UP'?'CURRENT':''}</span></div>
            <div className={`policy-step ${result.decision==='RESTRICT'?'current':''}`}><span className="policy-number amber">03</span><div><strong>Restrict action</strong><small>Critical action requires stronger or fresher evidence</small></div><span className="policy-state">{result.decision==='RESTRICT'?'CURRENT':''}</span></div>
            <div className={`policy-step ${result.decision==='REVOKE'?'current':''}`}><span className="policy-number red">04</span><div><strong>Revoke</strong><small>Drift threshold plus a changed validated server-side signal</small></div><span className="policy-state">{result.decision==='REVOKE'?'CURRENT':''}</span></div>
            <div className="policy-guard"><b>Experimental action hold</b><p>The trained IAM-UEBA reference trigger can pause one high-sensitivity middleware write for fresh TOTP and a one-time retry. It cannot grant routine access or revoke the session; deterministic policy still controls session-level decisions.</p></div>
          </section>
        </div>

        <section className="panel model-panel" id="model"><PanelHead kicker="DECISION EXPLANATION" title="Why this request received its result" detail="The evidence-aware policy decides authorization. The IF+LOF score is displayed separately as advisory information." />
          <div className="decision-reasons">{result.signals.map(signal=><div className={`decision-reason ${signal.changed?'changed':''}`} key={signal.key}><span className="decision-reason-icon">{signal.changed?'!':'✓'}</span><div><strong>{signal.label} {signal.changed?'changed':'matches baseline'}</strong><small>{signal.changed?`Added ${Math.round(signal.contribution*100)} points to the context-drift score.`:'Added no drift to the current score.'}</small></div><b>{Math.round(signal.contribution*100)}%</b></div>)}</div>
          {result.ml.detector_percentiles && <div className="research-note"><b>Live IF + LOF rank</b><span>Isolation Forest: {result.ml.detector_percentiles.isolation_forest.toFixed(1)}th percentile · Local Outlier Factor: {result.ml.detector_percentiles.local_outlier_factor.toFixed(1)}th percentile · anomaly: {result.ml.anomalous?'yes':'no'}. These relative ranks are not attack probabilities.</span></div>}
          <div className="research-note"><b>Experimental boundary</b><span>The model uses real but unlabeled accepted behavior. Its score is advisory-only and does not affect authorization; detection quality and false-challenge rate have not been established. LANL comparisons remain offline and do not validate browser sessions.</span></div>
        </section>

        <section className="panel events-panel" id="events"><PanelHead kicker="AUDIT TRAIL" title="Event timeline" detail="Events recorded by this service for the current server-side session." /><div className="event-list">{snapshot.events.length===0?<div className="empty-state">No events have been recorded for this session yet.</div>:snapshot.events.map(event=><EventRow key={event.event_id} item={event}/>)}</div></section>
        <footer className="page-footer"><span>ContextLatch <b>·</b> Security console</span><span>FastAPI <b>·</b> React + TypeScript <b>·</b> {snapshot.storage_engine || 'Configured storage'}</span></footer>
        </> : <>
          {pageData && <section className="page-guide"><div className="page-guide-icon">{icon('info')}</div><div><div className="eyebrow">UNDERSTANDING {PAGE_META[activePage].title.toUpperCase()}</div><h2>{pageGuides[activePage].title}</h2><p>{pageGuides[activePage].body}</p><small>{pageGuides[activePage].source}</small></div></section>}
          {pageData ? <DataPage page={activePage} data={pageData} notice={pageNotice} onRefresh={() => setPageRevision(value => value + 1)}  onRevoke={revokeSession} onSavePolicy={savePolicy} onRequireMfa={requestPageVerification} busy={busy}/> : !pageError && <div className="page-loading skeleton-content" aria-label={`Loading ${PAGE_META[activePage].title}`}><div className="skeleton-line wide"/><div className="skeleton-grid"><i/><i/><i/></div><div className="skeleton-block"/></div>}
          <footer className="page-footer"><span>ContextLatch <b>·</b> Security console</span><span>FastAPI <b>·</b> React + TypeScript <b>·</b> {snapshot.storage_engine || 'Configured storage'}</span></footer>
        </>}
      </div>
    </main>
    {challenge&&<div className="modal-scrim" role="presentation"><section className="verify-modal" role="dialog" aria-modal="true" aria-labelledby="verify-title"><button className="modal-close" type="button" disabled={busy} onClick={()=>void closeChallenge()} aria-label="Close">{icon('close')}</button><div className="modal-mark">{icon('shield')}</div><div className="eyebrow">AUTHENTICATOR CHECK</div><h2 id="verify-title">Verify it’s you</h2><p>{actionHoldId.current?'The model temporarily paused one sensitive operation. A valid code approves one retry of this exact route; closing this prompt leaves the operation paused.':stepUpRequired?`Context changed. This session remains locked until a valid authenticator code refreshes its baseline. Dismissed prompts: ${stepUpCloseCount} of 3; the third dismissal revokes the session.`:'Enter the current six-digit code from your enrolled authenticator app. A successful check refreshes the observed session baseline.'}</p><form onSubmit={submitCode}><label htmlFor="challenge-code">Authenticator code</label><input id="challenge-code" className="code-input" value={code} onChange={e=>setCode(e.target.value.replace(/\D/g,'').slice(0,6))} inputMode="numeric" pattern="[0-9]{6}" autoComplete="one-time-code" placeholder="000000" required autoFocus/><ErrorText error={error}/><button className="button button-primary full-button" disabled={busy||code.length!==6}>{busy?'Checking…':'Verify and continue'}</button></form></section></div>}
    {paletteOpen&&<div className="palette-scrim" role="presentation" onMouseDown={event=>{if(event.target===event.currentTarget)setPaletteOpen(false);}}><section className="command-palette" role="dialog" aria-modal="true" aria-label="Navigate ContextLatch"><div className="palette-title">Go to a workspace page <kbd>ESC</kbd></div><input aria-label="Filter workspace pages" autoFocus placeholder="Type a page name…" onChange={event=>{const query=event.target.value.toLowerCase();document.querySelectorAll<HTMLButtonElement>('.palette-item').forEach(button=>{button.hidden=!button.dataset.label?.includes(query);});}}/><div className="palette-items">{([['overview','Overview'],['organization','Organization'],['sessions','Sessions'],['evidence','Evidence & provenance'],['events','Event timeline'],['policy','Risk policy']] as [PageKey,string][]).map(([page,label])=><button className="palette-item" data-label={label.toLowerCase()} key={page} onClick={()=>{navigate(page);setPaletteOpen(false);}}>{icon(page)}<span>{label}</span><kbd>↵</kbd></button>)}</div></section></div>}
  </div>;
}

function PanelHead({kicker,title,detail}:{kicker:string;title:string;detail:string}) { return <div className="panel-head"><div><div className="panel-kicker">{kicker}</div><h2>{title}</h2><p>{detail}</p></div></div>; }
function EventRow({item}:{item:EventItem}) { const date = new Date(item.created_at*1000); return <div className="event-row"><span className={`event-marker ${(item.decision||'').toLowerCase()}`}/><div className="event-copy"><strong>{item.event_type}</strong><small>{item.detail?.changes && Array.isArray(item.detail.changes) ? `Changed signals: ${(item.detail.changes as string[]).join(', ')}` : item.detail?.signals && Array.isArray(item.detail.signals) ? 'Session context recorded after verification' : 'Observed and stored by this service'}</small></div><span className={`event-decision ${(item.decision||'').toLowerCase()}`}>{item.decision||'EVENT'}</span><time>{date.toLocaleString()}</time></div>; }
function ErrorText({error}:{error:string}) { return error ? <div className="error-text" role="alert">{error}</div> : null; }
function Login({stage,password,setPassword,username,setUsername,code,setCode,tenantId,setTenantId,totpSecret,onPassword,onCode,onPasskey,onOrganization,busy,error,theme,onToggleTheme}:{stage:'password'|'totp'|'enroll';password:string;setPassword:(v:string)=>void;username:string;setUsername:(v:string)=>void;code:string;setCode:(v:string)=>void;tenantId:string;setTenantId:(v:string)=>void;totpSecret:string;onPassword:(e:FormEvent)=>void;onCode:(e:FormEvent)=>void;onPasskey:()=>void;onOrganization:(e:FormEvent,values:{name:string;username:string;email:string;password:string})=>void;busy:boolean;error:string;theme:'light'|'dark';onToggleTheme:()=>void}) {
  const [registering, setRegistering] = useState(false);
  const [orgName, setOrgName] = useState(''); const [ownerName, setOwnerName] = useState(''); const [ownerEmail, setOwnerEmail] = useState(''); const [ownerPassword, setOwnerPassword] = useState('');
  const submitOrg = (event: FormEvent) => onOrganization(event, { name: orgName, username: ownerName, email: ownerEmail, password: ownerPassword });
  return <div className="login-shell"><div className="login-left"><a className="brand brand-light" href="#"><span className="brand-mark">C</span><span className="brand-name">Context<span>Latch</span></span></a><div className="login-story"><div className="eyebrow"><span className="eyebrow-mark"/> ADAPTIVE SESSION INTEGRITY</div><h1>Trust the session.<br/><em>Verify the change.</em></h1><p>ContextLatch evaluates real application requests against the context captured after multi-factor sign-in.</p><div className="flow-list"><div><b>01</b><span><strong>Authenticate</strong><small>Password followed by an authenticator code</small></span></div><div><b>02</b><span><strong>Capture context</strong><small>Record the request that completed sign-in</small></span></div><div><b>03</b><span><strong>Adapt the response</strong><small>Allow, request step-up, or revoke</small></span></div></div></div><div className="login-foot"><span>SESSION SECURITY</span><span>MFA · REQUEST CONTEXT · ORGANIZATION CONTROL</span></div></div><div className="login-right"><button className="theme-toggle login-theme-toggle" type="button" title={`Switch to ${theme === 'light' ? 'dark' : 'light'} appearance`} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} appearance`} onClick={onToggleTheme}>{icon(theme === 'light' ? 'theme-dark' : 'theme-light')}<span>{theme === 'light' ? 'Dark appearance' : 'Light appearance'}</span></button><div className="login-card">
    {stage==='password' && !registering && <><div className="login-card-kicker">SECURE WORKSPACE</div><h2>Sign in to ContextLatch</h2><p>Use your organization and username, then sign in with your password or enrolled device passkey.</p><form onSubmit={onPassword}><label htmlFor="tenant-id">Organization ID</label><input id="tenant-id" value={tenantId} onChange={e=>setTenantId(e.target.value)} autoComplete="organization" required/><label htmlFor="username">Username</label><input id="username" value={username} onChange={e=>setUsername(e.target.value)} autoComplete="username" required/><label htmlFor="password">Password</label><input id="password" type="password" value={password} onChange={e=>setPassword(e.target.value)} autoComplete="current-password"/><ErrorText error={error}/><button className="button button-primary full-button" disabled={busy||!password}>{busy?'Checking…':'Continue with password'} {icon('arrow')}</button></form><button className="button button-secondary full-button" type="button" onClick={onPasskey} disabled={busy||!username||!tenantId}>Use device passkey</button><p className="login-passkey-note">Your device may verify with Touch ID, Face ID, or its screen-lock credential. Set up a passkey after signing in once with your password and authenticator.</p><button className="text-button" type="button" onClick={()=>setRegistering(true)}>Create a new organization</button></>}
    {stage==='password' && registering && <><div className="login-card-kicker">NEW WORKSPACE</div><h2>Create an organization</h2><p>Set up the organization and owner account. Authenticator enrollment is required before access is granted.</p><form onSubmit={submitOrg}><label htmlFor="org-name">Organization name</label><input id="org-name" value={orgName} onChange={e=>setOrgName(e.target.value)} required/><label htmlFor="owner-username">Owner username</label><input id="owner-username" value={ownerName} onChange={e=>setOwnerName(e.target.value)} autoComplete="username" minLength={3} required/><label htmlFor="owner-email">Owner email</label><input id="owner-email" type="email" value={ownerEmail} onChange={e=>setOwnerEmail(e.target.value)} autoComplete="email" required/><label htmlFor="owner-password">Password</label><input id="owner-password" type="password" value={ownerPassword} onChange={e=>setOwnerPassword(e.target.value)} autoComplete="new-password" minLength={8} required/><ErrorText error={error}/><button className="button button-primary full-button" disabled={busy}>{busy?'Creating…':'Create organization'} {icon('arrow')}</button></form><button className="text-button" type="button" onClick={()=>setRegistering(false)}>Back to sign in</button></>}
    {stage==='enroll' && <><div className="login-card-kicker">AUTHENTICATOR SETUP</div><h2>Enroll an authenticator</h2><p>Add this key to Google Authenticator or another TOTP app, then enter its current six-digit code to finish sign-in.</p><label>Setup key</label><code className="totp-setup-key">{totpSecret}</code><form onSubmit={onCode}><label htmlFor="login-code">Six-digit code</label><input id="login-code" className="code-input" value={code} onChange={e=>setCode(e.target.value.replace(/\D/g,'').slice(0,6))} inputMode="numeric" autoComplete="one-time-code" placeholder="000000" required autoFocus/><ErrorText error={error}/><button className="button button-primary full-button" disabled={busy||code.length!==6}>{busy?'Verifying…':'Confirm and continue'} {icon('arrow')}</button></form></>}
    {stage==='totp' && <><div className="login-card-kicker">SECOND FACTOR</div><h2>Verify your sign-in</h2><p>Enter the current code from your enrolled authenticator app.</p><form onSubmit={onCode}><label htmlFor="login-code">Six-digit code</label><input id="login-code" className="code-input" value={code} onChange={e=>setCode(e.target.value.replace(/\D/g,'').slice(0,6))} inputMode="numeric" autoComplete="one-time-code" placeholder="000000" required autoFocus/><ErrorText error={error}/><button className="button button-primary full-button" disabled={busy||code.length!==6}>{busy?'Verifying…':'Verify sign-in'} {icon('arrow')}</button></form></>}
    <div className="login-security-note">{icon('info')}<span>Two-factor verification is required before a session baseline is created.</span></div></div><div className="login-right-foot">Authenticator protected <i/> No sample activity is preloaded</div></div></div>;
}

export default App;
