import React, { useEffect, useState } from 'react';
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from 'recharts';
import {
  ShieldAlert,
  Activity,
  Cpu,
  Sparkles,
  Play,
  Filter,
  Clock3,
  Lock,
  Search,
  Ban,
  CheckCircle2,
  Sun,
  Moon,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import './index.css';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || (import.meta.env.PROD ? '' : 'http://localhost:5000');
const OFFLINE_CACHE_KEY = 'sentinel_offline_data';
const ADMIN_TOKEN_STORAGE_KEY = 'sentinel_admin_token';
const THEME_STORAGE_KEY = 'sentinel_theme';
const CHART_WINDOWS = ['1h', '5h', '24h'];
const WINDOW_META = {
  '1h': { label: 'Last 1 hour', bucket: '1-minute buckets' },
  '5h': { label: 'Last 5 hours', bucket: '5-minute buckets' },
  '24h': { label: 'Last 24 hours', bucket: '15-minute buckets' },
};

const ACTION_LABELS = {
  block_ip: 'Block IP',
  rate_limit: 'Rate Limit',
  monitor: 'Monitor',
  dismiss: 'Dismiss',
};

const DEFAULT_DEMO_STATE = {
  running: false,
  duration_seconds: 30,
  remaining_seconds: 0,
  normal_count: 0,
  attack_count: 0,
};

function formatAlertTime(timestamp) {
  if (!timestamp) return null;
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toLocaleString(undefined, {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem(THEME_STORAGE_KEY) || 'dark');
  const [alerts, setAlerts] = useState([]);
  const [blockedIps, setBlockedIps] = useState([]);
  const [stats, setStats] = useState({ requests: 0, anomalies: 0, activeIps: 0 });
  const [chartData, setChartData] = useState([]);
  const [insightData, setInsightData] = useState({});
  const [investigations, setInvestigations] = useState({});
  const [investigationMeta, setInvestigationMeta] = useState({});
  const [investigatingIds, setInvestigatingIds] = useState({});
  const [blockBusyIps, setBlockBusyIps] = useState({});
  const [isConnected, setIsConnected] = useState(true);
  const [demoState, setDemoState] = useState(DEFAULT_DEMO_STATE);
  const [demoMode, setDemoMode] = useState(false);
  const [demoMessage, setDemoMessage] = useState('');
  const [controlBusy, setControlBusy] = useState(false);
  const [adminTokenInput, setAdminTokenInput] = useState(() => sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) || '');
  const [alertStatusMessage, setAlertStatusMessage] = useState('');
  const [selectedType, setSelectedType] = useState('all');
  const [selectedStatus, setSelectedStatus] = useState('all');
  const [selectedWindow, setSelectedWindow] = useState('1h');
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [adminOpen, setAdminOpen] = useState(false);

  const isLight = theme === 'light';
  const hasActiveFilter = selectedType !== 'all' || selectedStatus !== 'all';
  const hasSavedToken = Boolean((sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) || '').trim());

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  }, [theme]);

  const fetchDashboardData = async () => {
    try {
      const resp = await fetch(`${API_BASE_URL}/api/dashboard?window=${selectedWindow}`);
      if (!resp.ok) throw new Error("Backend error");
      const data = await resp.json();
      setAlerts(data.alerts);
      setBlockedIps(Array.isArray(data.blockedIps) ? data.blockedIps : []);
      setStats(data.stats);
      setChartData(data.chart);
      setIsConnected(true);

      // Cache latest DB payload for offline mode
      localStorage.setItem(OFFLINE_CACHE_KEY, JSON.stringify(data));
    } catch {
      console.error("Dashboard backend offline. Loading local cache.");
      setIsConnected(false);

      const cached = localStorage.getItem(OFFLINE_CACHE_KEY);
      if (cached) {
        const parsed = JSON.parse(cached);
        setAlerts(parsed.alerts);
        setBlockedIps(Array.isArray(parsed.blockedIps) ? parsed.blockedIps : []);
        setStats(parsed.stats);
        setChartData(parsed.chart);
      } else {
        // Fallback UI data if no cache exists
        setStats({ requests: 842, anomalies: 2, activeIps: 5 });
        setChartData([
          { time: '12:00', reqs: 12 }, { time: '12:10', reqs: 18 },
          { time: '12:20', reqs: 140 }, { time: '12:30', reqs: 15 }
        ]);
        setAlerts([
          { id: "mock1", ip_address: '99.99.99.99', type: 'Rule-based', reason: 'Offline Mock: High request rate.' }
        ]);
      }
    }
  };

  const fetchDemoStatus = async () => {
    try {
      const resp = await fetch(`${API_BASE_URL}/api/demo/status`);
      if (!resp.ok) throw new Error('Demo status fetch failed');
      const data = await resp.json();
      setDemoMode(Boolean(data.demo_mode));
      setDemoState({ ...DEFAULT_DEMO_STATE, ...(data.state || {}) });
      if (!data.demo_mode) {
        setDemoMessage('Demo mode is disabled on server.');
      }
    } catch {
      setDemoMode(false);
    }
  };

  const runDemo = async () => {
    setControlBusy(true);
    setDemoMessage('');
    try {
      const resp = await fetch(`${API_BASE_URL}/api/demo/run`, {
        method: 'POST',
      });
      const data = await resp.json();
      if (data.state) {
        setDemoState({ ...DEFAULT_DEMO_STATE, ...data.state });
      }
      if (!resp.ok) {
        throw new Error(data.error || 'Failed to start demo run.');
      }

      setDemoMessage(data.message || 'Demo traffic started for 30 seconds.');
    } catch (error) {
      setDemoMessage(error.message || 'Failed to start demo run.');
    } finally {
      setControlBusy(false);
    }
  };

  const saveAdminToken = () => {
    const value = adminTokenInput.trim();
    if (!value) {
      sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
      setAlertStatusMessage('Admin token cleared.');
      return;
    }
    sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, value);
    setAlertStatusMessage('Admin token saved for this browser session.');
  };

  const getAdminToken = () => (sessionStorage.getItem(ADMIN_TOKEN_STORAGE_KEY) || adminTokenInput).trim();

  const updateAlertStatus = async (alertId, status) => {
    const token = getAdminToken();
    if (!token) {
      setAdminOpen(true);
      setAlertStatusMessage('Enter the server admin token under Admin Access to update alert status.');
      return;
    }

    try {
      const resp = await fetch(`${API_BASE_URL}/api/alerts/${alertId}/status`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-Admin-Token': token,
        },
        body: JSON.stringify({ status }),
      });

      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Failed to update alert status.');
      }

      setAlertStatusMessage('');
      setAlerts(prev => prev.map(alert => {
        const currentId = alert.id || alert._id;
        if (currentId === alertId) {
          return { ...alert, status: data.alert?.status || status };
        }
        return alert;
      }));
    } catch (error) {
      setAlertStatusMessage(error.message || 'Failed to update alert status.');
    }
  };

  const investigateAlert = async (alertId, force = false) => {
    setInvestigatingIds(prev => ({ ...prev, [alertId]: true }));
    setInvestigationMeta(prev => ({ ...prev, [alertId]: { error: '' } }));
    try {
      const resp = await fetch(`${API_BASE_URL}/api/alerts/${alertId}/investigate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(force ? { force: true } : {}),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Investigation failed.');
      }

      setInvestigations(prev => ({ ...prev, [alertId]: data.investigation }));
      setInvestigationMeta(prev => ({ ...prev, [alertId]: { cached: Boolean(data.cached), error: '' } }));
      setAlerts(prev => prev.map(alert => {
        const currentId = alert.id || alert._id;
        if (currentId === alertId) {
          return { ...alert, investigation: data.investigation };
        }
        return alert;
      }));
    } catch (error) {
      setInvestigationMeta(prev => ({
        ...prev,
        [alertId]: { error: error.message || 'Investigation failed.' },
      }));
    } finally {
      setInvestigatingIds(prev => ({ ...prev, [alertId]: false }));
    }
  };

  const blockIp = async (ipAddress, reason, alertId) => {
    const token = getAdminToken();
    if (!token) {
      setAdminOpen(true);
      setAlertStatusMessage('Enter the server admin token under Admin Access to block an IP.');
      return;
    }

    setBlockBusyIps(prev => ({ ...prev, [ipAddress]: true }));
    try {
      const resp = await fetch(`${API_BASE_URL}/api/blocked-ips`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Admin-Token': token,
        },
        body: JSON.stringify({ ip_address: ipAddress, reason, alert_id: alertId }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Failed to block IP.');
      }
      setBlockedIps(prev => (prev.includes(ipAddress) ? prev : [ipAddress, ...prev]));
      setAlertStatusMessage(`Blocked ${ipAddress} (approved manually).`);
    } catch (error) {
      setAlertStatusMessage(error.message || 'Failed to block IP.');
    } finally {
      setBlockBusyIps(prev => ({ ...prev, [ipAddress]: false }));
    }
  };

  const unblockIp = async (ipAddress) => {
    const token = getAdminToken();
    if (!token) {
      setAdminOpen(true);
      setAlertStatusMessage('Enter the server admin token under Admin Access to unblock an IP.');
      return;
    }

    setBlockBusyIps(prev => ({ ...prev, [ipAddress]: true }));
    try {
      const resp = await fetch(`${API_BASE_URL}/api/blocked-ips/${encodeURIComponent(ipAddress)}`, {
        method: 'DELETE',
        headers: {
          'X-Admin-Token': token,
        },
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Failed to unblock IP.');
      }
      setBlockedIps(prev => prev.filter(ip => ip !== ipAddress));
      setAlertStatusMessage(`Unblocked ${ipAddress}.`);
    } catch (error) {
      setAlertStatusMessage(error.message || 'Failed to unblock IP.');
    } finally {
      setBlockBusyIps(prev => ({ ...prev, [ipAddress]: false }));
    }
  };

  const filteredAlerts = alerts.filter(alert => {
    const alertType = alert.type || 'unknown';
    const alertStatus = (alert.status || 'new').toLowerCase();
    const typeMatches = selectedType === 'all' || alertType === selectedType;
    const statusMatches = selectedStatus === 'all' || alertStatus === selectedStatus;
    return typeMatches && statusMatches;
  });

  const currentWindowMeta = WINDOW_META[selectedWindow] || WINDOW_META['1h'];
  const chartTickColor = isLight ? '#334155' : '#dce9ff';
  const chartGridColor = isLight ? 'rgba(51, 65, 85, 0.16)' : 'rgba(121, 164, 230, 0.2)';
  const chartAxisColor = isLight ? 'rgba(51, 65, 85, 0.28)' : 'rgba(121, 164, 230, 0.28)';
  const chartTooltipBg = isLight ? 'rgba(255, 255, 255, 0.96)' : 'rgba(7, 14, 24, 0.95)';
  const chartTooltipLabel = isLight ? '#0f172a' : '#ecf3ff';
  const chartTooltipItem = isLight ? '#0284c7' : '#7bf0ff';
  const lineStartColor = isLight ? '#0284c7' : '#7bf0ff';
  const lineEndColor = isLight ? '#d97706' : '#ffc857';
  const lineGlowColor = isLight ? 'rgba(2, 132, 199, 0.18)' : 'rgba(77, 213, 255, 0.22)';

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 5000);
    return () => clearInterval(interval);
  }, [selectedWindow]);

  useEffect(() => {
    fetchDemoStatus();
    const pollMs = demoState.running ? 2000 : 5000;
    const demoInterval = setInterval(fetchDemoStatus, pollMs);
    return () => clearInterval(demoInterval);
  }, [demoState.running]);

  const explainAnomaly = async (alertId, ip) => {
    setInsightData(prev => ({ ...prev, [alertId]: "Loading AI Analysis..." }));
    try {
      const resp = await fetch(`${API_BASE_URL}/api/explain/${alertId}`);
      const data = await resp.json();
      setInsightData(prev => ({ ...prev, [alertId]: data.insight || "Insight unavailable." }));
    } catch {
      setTimeout(() => {
        const insight = `User at IP ${ip} exhibits baseline suspicious behavior. Backend ML endpoint unreachable.`;
        setInsightData(prev => ({ ...prev, [alertId]: insight }));
      }, 500);
    }
  };

  return (
    <div className="dashboard-container">
      <header className="header">
        <h1>SentinelAI</h1>
        <div className="header-actions">
          <button
            className="btn-theme-toggle"
            type="button"
            aria-label={`Switch to ${isLight ? 'dark' : 'light'} mode`}
            onClick={() => setTheme(prev => (prev === 'light' ? 'dark' : 'light'))}
          >
            {isLight ? <Moon size={16} /> : <Sun size={16} />}
            {isLight ? 'Dark' : 'Light'}
          </button>
          <div className={`header-status ${!isConnected ? 'header-status-disconnected' : ''}`}>
            <div className={`status-dot ${!isConnected ? 'status-dot-disconnected' : ''}`}></div>
            {isConnected ? "Monitoring Active" : "Backend Offline"}
          </div>
        </div>
      </header>

      <div className="grid-metrics">
        <div className="glass-panel metric-card">
          <div className="metric-title metric-title-row">
            <Activity size={16} /> Total Traffic ({selectedWindow})
          </div>
          <div className="metric-value">{stats.requests}</div>
        </div>
        <div className="glass-panel metric-card">
          <div className="metric-title metric-title-row">
            <ShieldAlert size={16} color="var(--accent-red)" /> Anomalies Detected
          </div>
          <div className="metric-value metric-value-alert">{stats.anomalies}</div>
        </div>
        <div className="glass-panel metric-card">
          <div className="metric-title metric-title-row">
            <Cpu size={16} /> Tracked IPs
          </div>
          <div className="metric-value">{stats.activeIps}</div>
        </div>
      </div>

      <div className="demo-toggle-row">
        <button
          className="btn-toggle-demo"
          disabled={!isConnected || !demoMode || controlBusy || demoState.running}
          onClick={runDemo}
        >
          <Play size={16} />
          {demoState.running
            ? `Demo Running (${demoState.remaining_seconds}s left)`
            : 'Run 30s Demo'}
        </button>
        <span className="demo-toggle-hint">
          {demoState.running
            ? `Generating normal (${demoState.normal_count}) & attack (${demoState.attack_count}) traffic...`
            : demoMessage || 'Triggers a 30-second burst of normal and attack API traffic (no token required).'}
        </span>
      </div>

      <div className="grid-main">
        <div className="glass-panel chart-panel">
          <div className="panel-header">
            <h2 className="panel-title">Traffic Volume / Minute</h2>
            <span className="panel-chip">
              {currentWindowMeta.label}
            </span>
          </div>
          <div className="window-switcher" role="tablist" aria-label="Traffic chart time range">
            <div className="window-switcher-label"><Clock3 size={14} /> Time Window</div>
            <div className="window-switcher-buttons">
              {CHART_WINDOWS.map((windowKey) => (
                <button
                  key={windowKey}
                  className={`btn-window ${selectedWindow === windowKey ? 'btn-window-active' : ''}`}
                  onClick={() => setSelectedWindow(windowKey)}
                >
                  {windowKey}
                </button>
              ))}
            </div>
          </div>
          <p className="chart-meta">Aggregation: {currentWindowMeta.bucket}</p>
          <div className="chart-container">
            {chartData.length === 0 ? (
              <p className="chart-empty">No request data for this time window yet.</p>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={chartData} margin={{ top: 16, right: 16, left: -8, bottom: 10 }}>
                  <defs>
                    <linearGradient id="reqLine" x1="0" y1="0" x2="1" y2="0">
                      <stop offset="0%" stopColor={lineStartColor} />
                      <stop offset="100%" stopColor={lineEndColor} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="4 4" stroke={chartGridColor} vertical={false} />
                  <XAxis
                    dataKey="time"
                    tick={{ fill: chartTickColor, fontSize: 12 }}
                    axisLine={{ stroke: chartAxisColor }}
                    tickLine={{ stroke: chartAxisColor }}
                    minTickGap={20}
                  />
                  <YAxis
                    tick={{ fill: chartTickColor, fontSize: 12 }}
                    axisLine={{ stroke: chartAxisColor }}
                    tickLine={{ stroke: chartAxisColor }}
                    allowDecimals={false}
                  />
                  <Tooltip
                    cursor={{ stroke: 'rgba(77, 213, 255, 0.35)', strokeWidth: 1 }}
                    contentStyle={{
                      backgroundColor: chartTooltipBg,
                      border: '1px solid var(--panel-border)',
                      borderRadius: '10px',
                    }}
                    labelStyle={{ color: chartTooltipLabel, fontWeight: 700 }}
                    itemStyle={{ color: chartTooltipItem, fontWeight: 700 }}
                  />
                  <Line
                    type="monotone"
                    dataKey="reqs"
                    stroke={lineGlowColor}
                    strokeWidth={9}
                    dot={false}
                    activeDot={false}
                    isAnimationActive={false}
                    tooltipType="none"
                  />
                  <Line
                    type="monotone"
                    dataKey="reqs"
                    stroke="url(#reqLine)"
                    strokeWidth={3.4}
                    dot={{ r: 3.6, fill: lineStartColor, stroke: chartTooltipBg, strokeWidth: 1 }}
                    activeDot={{ r: 6.5, fill: lineEndColor, stroke: chartTooltipLabel, strokeWidth: 1.2 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="alerts-column">
          <div className="glass-panel alerts-toolbar-panel">
            <div className="alerts-toolbar-row">
              <button
                type="button"
                className={`btn-drawer-toggle ${filtersOpen ? 'btn-drawer-toggle-open' : ''}`}
                onClick={() => setFiltersOpen(prev => !prev)}
              >
                <Filter size={14} />
                Filters
                {hasActiveFilter && <span className="drawer-dot" aria-label="active filter" />}
                {filtersOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </button>
              <button
                type="button"
                className={`btn-drawer-toggle ${adminOpen ? 'btn-drawer-toggle-open' : ''}`}
                onClick={() => setAdminOpen(prev => !prev)}
              >
                <Lock size={14} />
                Admin Access
                {hasSavedToken && <span className="drawer-dot drawer-dot-ok" aria-label="token saved" />}
                {adminOpen ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              </button>
              <span className="panel-chip toolbar-count">{filteredAlerts.length} shown</span>
            </div>

            {filtersOpen && (
              <div className="drawer-section">
                <div className="filter-grid">
                  <label className="filter-field">
                    <span>Type</span>
                    <select value={selectedType} onChange={(e) => setSelectedType(e.target.value)}>
                      <option value="all">All</option>
                      <option value="Rule-based">Rule-based</option>
                      <option value="ML-based">ML-based</option>
                    </select>
                  </label>
                  <label className="filter-field">
                    <span>Status</span>
                    <select value={selectedStatus} onChange={(e) => setSelectedStatus(e.target.value)}>
                      <option value="all">All</option>
                      <option value="new">New</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                    </select>
                  </label>
                </div>
              </div>
            )}

            {adminOpen && (
              <div className="drawer-section">
                <label className="filter-field">
                  <span>Server Admin Token (status updates &amp; IP blocks)</span>
                  <div className="token-row">
                    <input
                      className="token-input"
                      type="password"
                      placeholder="Enter server admin token"
                      value={adminTokenInput}
                      onChange={(e) => setAdminTokenInput(e.target.value)}
                    />
                    <button className="btn-dev" type="button" onClick={saveAdminToken}>Save</button>
                  </div>
                </label>
              </div>
            )}

            {alertStatusMessage && <p className="demo-message toolbar-message">{alertStatusMessage}</p>}
          </div>

          <div className="glass-panel alerts-panel">
            <div className="panel-header">
              <h2 className="panel-title">Recent Alerts</h2>
              <span className="panel-chip">
                Latest 20 Anomalies
              </span>
            </div>
            <div className="alert-list">
              {filteredAlerts.length === 0 ? (
                <p className="empty-state">No anomalies detected yet.</p>
              ) : (
                filteredAlerts.map((alert) => {
                  const alertId = alert.id || alert._id;
                  const inv = investigations[alertId] || alert.investigation || null;
                  const meta = investigationMeta[alertId] || {};
                  const isBusy = Boolean(investigatingIds[alertId]);
                  const isBlocked = blockedIps.includes(alert.ip_address);
                  const isBlockBusy = Boolean(blockBusyIps[alert.ip_address]);

                  return (
                    <div key={alertId} className="alert-item">
                      <div className="alert-header">
                        <span className="alert-ip">{alert.ip_address}</span>
                        <div className="alert-badges">
                          <span className="alert-badge">{alert.type}</span>
                          <span className={`alert-status-badge alert-status-${(alert.status || 'new').toLowerCase()}`}>{alert.status || 'new'}</span>
                          {isBlocked && <span className="alert-blocked-badge">Blocked</span>}
                        </div>
                      </div>
                      <div className="alert-reason">{alert.reason}</div>
                      <div className="alert-meta">
                        <span className="alert-meta-chip">Severity: {alert.severity || 'medium'}</span>
                        <span className="alert-meta-chip">Confidence: {alert.confidence ?? 70}%</span>
                        {formatAlertTime(alert.timestamp) && (
                          <span className="alert-meta-chip alert-time-chip">
                            <Clock3 size={11} /> {formatAlertTime(alert.timestamp)}
                          </span>
                        )}
                      </div>
                      <div className="alert-actions">
                        <button className="btn-mini" onClick={() => updateAlertStatus(alertId, 'investigating')}>Investigating</button>
                        <button className="btn-mini" onClick={() => updateAlertStatus(alertId, 'resolved')}>Resolved</button>
                      </div>
                      <div className="alert-actions">
                        <button className="btn-insight" onClick={() => explainAnomaly(alertId, alert.ip_address)}>
                          <Sparkles size={14} /> Explain Anomaly
                        </button>
                        <button
                          className="btn-investigate"
                          disabled={isBusy}
                          onClick={() => investigateAlert(alertId, Boolean(inv))}
                        >
                          <Search size={14} /> {isBusy ? 'Investigating...' : inv ? 'Re-run Investigate' : 'Investigate'}
                        </button>
                      </div>
                      {insightData[alertId] && (
                        <div className="ai-insight-box">
                          <strong>AI Insight:</strong> {insightData[alertId]}
                        </div>
                      )}
                      {meta.error && (
                        <div className="inv-error">{meta.error}</div>
                      )}
                      {inv && (
                        <div className="investigation-box">
                          <div className="inv-header">
                            <strong className="inv-title">{inv.attack_type}</strong>
                            <div className="alert-badges">
                              <span className="alert-meta-chip">Confidence: {inv.confidence}%</span>
                              <span className="alert-meta-chip">
                                {inv.source === 'gemini' ? 'Gemini Agent' : 'Template Fallback'}
                              </span>
                              {meta.cached && <span className="alert-meta-chip">Cached</span>}
                            </div>
                          </div>

                          <div className="inv-action-row">
                            <span className={`inv-action-badge inv-action-${inv.recommended_action}`}>
                              Recommended: {ACTION_LABELS[inv.recommended_action] || inv.recommended_action}
                            </span>
                            <span className="inv-action-reason">{inv.action_reason}</span>
                          </div>

                          {Array.isArray(inv.evidence) && inv.evidence.length > 0 && (
                            <div className="inv-section">
                              <div className="inv-label">Evidence</div>
                              <ul className="inv-evidence-list">
                                {inv.evidence.map((item, idx) => (
                                  <li key={idx}>{item}</li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {Array.isArray(inv.steps) && inv.steps.length > 0 && (
                            <div className="inv-section">
                              <div className="inv-label">Tool Steps ({inv.steps.length}/5)</div>
                              <ol className="inv-steps-list">
                                {inv.steps.map((step) => (
                                  <li key={step.step} className="inv-step-item">
                                    <span className="inv-step-tool">#{step.step} {step.tool}</span>
                                    <span className="inv-step-summary">{step.summary}</span>
                                  </li>
                                ))}
                              </ol>
                            </div>
                          )}

                          <div className="inv-human-bar">
                            {isBlocked ? (
                              <button
                                className="btn-mini"
                                disabled={isBlockBusy}
                                onClick={() => unblockIp(alert.ip_address)}
                              >
                                <CheckCircle2 size={13} /> {isBlockBusy ? 'Updating...' : 'Unblock IP'}
                              </button>
                            ) : (
                              <button
                                className="btn-mini btn-block-ip"
                                disabled={isBlockBusy}
                                onClick={() => blockIp(alert.ip_address, `${inv.attack_type}: ${inv.action_reason}`, alertId)}
                              >
                                <Ban size={13} /> {isBlockBusy ? 'Blocking...' : `Block ${alert.ip_address}`}
                              </button>
                            )}
                            <span className="inv-approval-note">Human click required to enforce IP blocks.</span>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default App;
