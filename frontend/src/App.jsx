import { useEffect, useMemo, useReducer, useState } from 'react'
import {
  ANALYSIS_STATUS,
  analysisFailureToState,
  analysisReducer,
  createAnalysisState,
  providerLabel,
  requestAlertAnalysis,
} from './analysis.js'
import { filterAlerts } from './dashboard.js'
import './styles.css'

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8010'
const SEVERITIES = ['critical', 'high', 'medium', 'low']
const STATUSES = ['new', 'investigating', 'closed']

async function readJson(response) {
  const payload = await response.json().catch(() => ({}))
  if (!response.ok) {
    throw new Error(payload?.detail?.message || 'The API returned an error.')
  }
  return payload
}

function displayName(value) {
  return value.replaceAll('_', ' ')
}

function formatTimestamp(value) {
  return new Date(value).toLocaleString([], {
    dateStyle: 'medium',
    timeStyle: 'short',
  })
}

export default function App() {
  const [health, setHealth] = useState(null)
  const [datasets, setDatasets] = useState([])
  const [alerts, setAlerts] = useState([])
  const [selectedAlertId, setSelectedAlertId] = useState(null)
  const [selectedAlert, setSelectedAlert] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [loading, setLoading] = useState(true)
  const [detailLoading, setDetailLoading] = useState(false)
  const [error, setError] = useState('')
  const [detailError, setDetailError] = useState('')
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [assigneeDraft, setAssigneeDraft] = useState('')
  const [updating, setUpdating] = useState(false)
  const [updateMessage, setUpdateMessage] = useState('')
  const [updateError, setUpdateError] = useState('')
  const [analysisState, dispatchAnalysis] = useReducer(
    analysisReducer,
    undefined,
    createAnalysisState,
  )

  useEffect(() => {
    let active = true

    async function loadDashboard() {
      setLoading(true)
      try {
        const responses = await Promise.all([
          fetch(`${API_BASE_URL}/health`),
          fetch(`${API_BASE_URL}/api/demo/datasets`),
          fetch(`${API_BASE_URL}/api/alerts`),
        ])
        const [healthPayload, datasetPayload, alertPayload] = await Promise.all(
          responses.map(readJson),
        )
        if (!active) return
        setHealth(healthPayload)
        setDatasets(datasetPayload)
        setAlerts(alertPayload)
        setSelectedAlertId((current) => (
          current && alertPayload.some((alert) => alert.id === current)
            ? current
            : alertPayload[0]?.id ?? null
        ))
        setError('')
      } catch (loadError) {
        if (!active) return
        setError(loadError.message || `API unavailable at ${API_BASE_URL}`)
      } finally {
        if (active) setLoading(false)
      }
    }

    loadDashboard()
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    if (!selectedAlertId) {
      setSelectedAlert(null)
      setTimeline([])
      dispatchAnalysis({ type: 'reset' })
      return undefined
    }

    let active = true
    setDetailLoading(true)
    setDetailError('')
    dispatchAnalysis({ type: 'reset' })

    async function loadAlertDetails() {
      try {
        const responses = await Promise.all([
          fetch(`${API_BASE_URL}/api/alerts/${selectedAlertId}`),
          fetch(`${API_BASE_URL}/api/alerts/${selectedAlertId}/events`),
        ])
        const [alertPayload, eventPayload] = await Promise.all(
          responses.map(readJson),
        )
        if (!active) return
        setSelectedAlert(alertPayload)
        setTimeline(eventPayload)
        setAssigneeDraft(alertPayload.assigned_to || '')
      } catch (loadError) {
        if (!active) return
        setDetailError(loadError.message || 'The alert details could not be loaded.')
      } finally {
        if (active) setDetailLoading(false)
      }
    }

    loadAlertDetails()
    return () => {
      active = false
    }
  }, [selectedAlertId])

  const severityCounts = useMemo(
    () => SEVERITIES.reduce((counts, severity) => {
      counts[severity] = alerts.filter((alert) => alert.severity === severity).length
      return counts
    }, {}),
    [alerts],
  )

  const filteredAlerts = useMemo(
    () => filterAlerts(alerts, {
      search,
      severity: severityFilter,
      status: statusFilter,
    }),
    [alerts, search, severityFilter, statusFilter],
  )

  async function updateSelectedAlert(changes) {
    if (!selectedAlertId) return
    setUpdating(true)
    setUpdateMessage('')
    setUpdateError('')
    try {
      const response = await fetch(`${API_BASE_URL}/api/alerts/${selectedAlertId}`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(changes),
      })
      const updated = await readJson(response)
      setSelectedAlert(updated)
      setAlerts((current) => current.map((alert) => (
        alert.id === updated.id ? updated : alert
      )))
      setAssigneeDraft(updated.assigned_to || '')
      setUpdateMessage('Alert updated.')
    } catch (updateException) {
      setUpdateError(updateException.message || 'The alert could not be updated.')
    } finally {
      setUpdating(false)
    }
  }

  async function analyzeSelectedAlert() {
    const alertId = selectedAlertId
    if (!alertId) return
    dispatchAnalysis({ type: 'start', alertId })
    try {
      const data = await requestAlertAnalysis(fetch, API_BASE_URL, alertId)
      dispatchAnalysis({ type: 'success', alertId, data })
    } catch (analysisException) {
      const failure = analysisFailureToState(analysisException)
      dispatchAnalysis({
        type: 'failure',
        alertId,
        status: failure.status,
        message: failure.message,
      })
    }
  }

  function closeInvestigation() {
    setSelectedAlertId(null)
    setSelectedAlert(null)
    setTimeline([])
    dispatchAnalysis({ type: 'reset' })
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">SECURITY OPERATIONS</p>
          <h1>AI SOC Analyst</h1>
        </div>
        <span className={`status-pill ${health ? 'ready' : 'pending'}`}>
          {health ? 'Dashboard ready' : 'Connecting'}
        </span>
      </header>

      <section className="hero-card">
        <div>
          <p className="eyebrow">PHASE 4</p>
          <h2>SOC dashboard</h2>
          <p className="muted">
            Prioritize alerts, inspect the evidence, and follow the linked normalized event timeline.
          </p>
        </div>
        <div className="metric">
          <strong>{health?.seed?.events ?? '—'}</strong>
          <span>normalized events</span>
        </div>
        <div className="metric">
          <strong>{alerts.length || '—'}</strong>
          <span>alerts in queue</span>
        </div>
      </section>

      {error && <p className="error">{error}</p>}

      {loading ? (
        <section className="panel state-panel">
          <p className="state-message">Loading dashboard data…</p>
        </section>
      ) : (
        <>
          <section className="dashboard-summary" aria-label="Alert summary">
            <div className="summary-card total">
              <span>Total alerts</span>
              <strong>{alerts.length}</strong>
            </div>
            {SEVERITIES.map((severity) => (
              <div className={`summary-card ${severity}`} key={severity}>
                <span>{severity} alerts</span>
                <strong>{severityCounts[severity]}</strong>
              </div>
            ))}
          </section>

          <section className="dashboard-grid">
            <section className="panel queue-panel">
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">ALERT QUEUE</p>
                  <h2>Prioritize investigation</h2>
                </div>
                <span className="quiet-label">{filteredAlerts.length} shown</span>
              </div>
              <div className="queue-controls">
                <input
                  aria-label="Search alerts"
                  placeholder="Search alerts, users, hosts, or IPs"
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                />
                <select
                  aria-label="Filter by severity"
                  value={severityFilter}
                  onChange={(event) => setSeverityFilter(event.target.value)}
                >
                  <option value="all">All severities</option>
                  {SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
                </select>
                <select
                  aria-label="Filter by status"
                  value={statusFilter}
                  onChange={(event) => setStatusFilter(event.target.value)}
                >
                  <option value="all">All statuses</option>
                  {STATUSES.map((status) => <option key={status} value={status}>{status}</option>)}
                </select>
              </div>
              <div className="queue-list">
                {filteredAlerts.length === 0 ? (
                  <p className="state-message">No alerts match the current filters.</p>
                ) : filteredAlerts.map((alert) => (
                  <button
                    className={`queue-row ${selectedAlertId === alert.id ? 'selected' : ''}`}
                    key={alert.id}
                    type="button"
                    onClick={() => setSelectedAlertId(alert.id)}
                  >
                    <span className={`severity ${alert.severity}`}>{alert.severity}</span>
                    <span className="queue-row-copy">
                      <strong>{alert.title}</strong>
                      <span>{displayName(alert.attack_type)} · {alert.evidence_event_ids.length} events</span>
                    </span>
                    <span className="queue-row-score">
                      <b>{alert.risk_score}</b>
                      <span>{alert.status}</span>
                    </span>
                  </button>
                ))}
              </div>
            </section>

            <section className="panel investigation-panel">
              {detailLoading ? (
                <p className="state-message">Loading alert investigation…</p>
              ) : detailError ? (
                <p className="error">{detailError}</p>
              ) : !selectedAlert ? (
                <p className="state-message">Select an alert to investigate.</p>
              ) : (
                <>
                  <div className="investigation-header">
                    <div>
                      <p className="eyebrow">ALERT INVESTIGATION</p>
                      <h2>{selectedAlert.title}</h2>
                      <span className="investigation-id">{selectedAlert.id}</span>
                    </div>
                    <div className="investigation-score">
                      <span className={`severity ${selectedAlert.severity}`}>{selectedAlert.severity}</span>
                      <strong>{selectedAlert.risk_score}/100</strong>
                    </div>
                  </div>

                  <div className="investigation-toolbar">
                    <button
                      className="button-secondary"
                      type="button"
                      onClick={closeInvestigation}
                    >
                      Back to alert list
                    </button>
                    <button
                      className="button-primary"
                      type="button"
                      disabled={analysisState.status === ANALYSIS_STATUS.LOADING}
                      onClick={analyzeSelectedAlert}
                    >
                      {analysisState.status === ANALYSIS_STATUS.LOADING
                        ? 'Analyzing alert…'
                        : analysisState.status === ANALYSIS_STATUS.SUCCESS
                          ? 'Refresh analysis'
                          : 'Analyze alert'}
                    </button>
                  </div>

                  <div className="investigation-actions">
                    <label>
                      Status
                      <select
                        value={selectedAlert.status}
                        disabled={updating}
                        onChange={(event) => updateSelectedAlert({ status: event.target.value })}
                      >
                        {STATUSES.map((status) => <option key={status} value={status}>{status}</option>)}
                      </select>
                    </label>
                    <label className="assignment-form">
                      Assigned to
                      <span>
                        <input
                          aria-label="Assigned analyst"
                          placeholder="analyst.demo"
                          value={assigneeDraft}
                          onChange={(event) => setAssigneeDraft(event.target.value)}
                        />
                        <button
                          className="button-secondary"
                          type="button"
                          disabled={updating || !assigneeDraft.trim()}
                          onClick={() => updateSelectedAlert({ assigned_to: assigneeDraft.trim() })}
                        >
                          Assign
                        </button>
                      </span>
                    </label>
                  </div>
                  {updateMessage && <p className="success-message">{updateMessage}</p>}
                  {updateError && <p className="error">{updateError}</p>}

                  <div className="investigation-columns">
                    <section>
                      <h3>Why this fired</h3>
                      <ul className="evidence-list">
                        {(selectedAlert.rule_matches?.[0]?.evidence || []).map((item) => <li key={item}>{item}</li>)}
                      </ul>
                    </section>
                    <section>
                      <h3>Entities</h3>
                      <div className="entity-list">
                        <span><b>IPs</b>{selectedAlert.source_ips.join(', ') || 'None'}</span>
                        <span><b>Users</b>{selectedAlert.affected_users.join(', ') || 'None'}</span>
                        <span><b>Hosts</b>{selectedAlert.affected_hosts.join(', ') || 'None'}</span>
                      </div>
                    </section>
                  </div>

                  <section
                    className="analysis-panel"
                    aria-busy={analysisState.status === ANALYSIS_STATUS.LOADING}
                    aria-live="polite"
                  >
                    <div className="analysis-panel-heading">
                      <div>
                        <p className="eyebrow">AI COPILOT</p>
                        <h3>Alert analysis</h3>
                      </div>
                      {analysisState.status === ANALYSIS_STATUS.SUCCESS && analysisState.data && (
                        <div className="analysis-badges">
                          <span className="provider-badge">
                            {providerLabel(analysisState.data.provider)}
                          </span>
                          <span className={`confidence-badge ${analysisState.data.confidence}`}>
                            {analysisState.data.confidence} confidence
                          </span>
                        </div>
                      )}
                    </div>

                    {analysisState.status === ANALYSIS_STATUS.IDLE && (
                      <p className="state-message">
                        Run analysis to summarize this alert using only its linked evidence.
                      </p>
                    )}
                    {analysisState.status === ANALYSIS_STATUS.LOADING && (
                      <p className="state-message">Requesting alert analysis…</p>
                    )}
                    {[ANALYSIS_STATUS.UNAVAILABLE, ANALYSIS_STATUS.MALFORMED, ANALYSIS_STATUS.NETWORK_ERROR, ANALYSIS_STATUS.ERROR]
                      .includes(analysisState.status) && (
                        <div className="analysis-state-error">
                          <p className="error">{analysisState.message}</p>
                          <button
                            className="button-secondary"
                            type="button"
                            onClick={analyzeSelectedAlert}
                          >
                            Retry analysis
                          </button>
                        </div>
                      )}
                    {analysisState.status === ANALYSIS_STATUS.SUCCESS && analysisState.data && (
                      <>
                        <p className="analysis-summary">{analysisState.data.summary}</p>
                        <div className="analysis-grid">
                          {[
                            ['Evidence linked to alert', 'observed_evidence'],
                            ['Likely impact', 'likely_impact'],
                            ['Recommended investigation actions', 'recommended_actions'],
                            ['Missing information', 'missing_information'],
                            ['Questions for the analyst', 'questions_for_analyst'],
                          ].map(([heading, field]) => (
                            <section className="analysis-section" key={field}>
                              <h4>{heading}</h4>
                              <ul>
                                {analysisState.data[field].map((item) => <li key={item}>{item}</li>)}
                              </ul>
                            </section>
                          ))}
                        </div>
                      </>
                    )}
                  </section>

                  <section className="timeline-section">
                    <div className="timeline-heading">
                      <h3>Event timeline</h3>
                      <span>{timeline.length} linked normalized event{timeline.length === 1 ? '' : 's'}</span>
                    </div>
                    <div className="timeline">
                      {timeline.length === 0 ? (
                        <p className="state-message">No linked events are available.</p>
                      ) : timeline.map((event) => (
                        <article className="timeline-event" key={event.id}>
                          <span className="timeline-dot" />
                          <div className="timeline-body">
                            <div className="timeline-meta">
                              <strong>{formatTimestamp(event.timestamp)}</strong>
                              <span>{event.id}</span>
                            </div>
                            <b>{displayName(event.event_type)}</b>
                            <span>{event.source_type} · {event.source_ip || 'no source IP'} · {event.username || 'no user'}</span>
                            <p className="raw-message">{event.raw_message}</p>
                          </div>
                        </article>
                      ))}
                    </div>
                  </section>
                </>
              )}
            </section>
          </section>

          <section className="panel fixture-panel">
            <div className="panel-heading">
              <div>
                <p className="eyebrow">DEMO FIXTURES</p>
                <h2>Detection coverage</h2>
              </div>
              <span className="quiet-label">{datasets.length} scenarios</span>
            </div>
            <div className="dataset-list">
              {datasets.map((dataset) => (
                <div className="dataset-row" key={dataset.dataset_id}>
                  <div>
                    <strong>{displayName(dataset.dataset_id)}</strong>
                    <span>{dataset.event_count} normalized event{dataset.event_count === 1 ? '' : 's'}</span>
                  </div>
                  <div className="dataset-meta">
                    <span>{dataset.expected_severity}</span>
                    <b>{dataset.risk_score_target}/100</b>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </>
      )}

      <footer>
        <span>AI analysis API: deterministic fallback available.</span>
        <span>No external provider or response actions are active.</span>
      </footer>
    </main>
  )
}
