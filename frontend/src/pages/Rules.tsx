import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Card, ErrorBox, Loading, SeverityBadge } from '../components/ui'
import { api, patch, post, type Severity } from '../lib/api'
import { useAuth } from '../lib/auth'
import { fmtTime, mitreUrl } from '../lib/format'
import { useApi } from '../lib/hooks'

interface Rule {
  id: number; slug: string; name: string; description: string; severity: Severity; mitre_technique: string
  enabled: boolean; last_run_at: string | null; last_run_ms: number | null
  total_alerts: number; open_alerts: number; false_positives: number; precision_pct: number | null
}
interface RunResult { rule_slug: string; new_alerts: number; duration_ms: number }

export default function Rules() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const { data, error, loading, reload } = useApi<Rule[]>('/rules')
  const [sql, setSql] = useState<Record<number, string>>({})
  const [running, setRunning] = useState(false)
  const [runResult, setRunResult] = useState<RunResult[] | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)

  async function toggleSql(id: number) {
    if (sql[id]) {
      const { [id]: _drop, ...rest } = sql
      void _drop
      setSql(rest)
      return
    }
    const r = await api<{ source: string }>(`/rules/${id}/sql`)
    setSql({ ...sql, [id]: r.source })
  }

  async function toggleEnabled(rule: Rule) {
    try {
      await patch(`/rules/${rule.id}`, { enabled: !rule.enabled })
      reload()
    } catch (e) {
      setActionError((e as Error).message)
    }
  }

  async function runAll() {
    setRunning(true)
    setActionError(null)
    try {
      setRunResult(await post<RunResult[]>('/rules/run', {}))
      reload()
    } catch (e) {
      setActionError((e as Error).message)
    } finally {
      setRunning(false)
    }
  }

  if (loading && !data) return <Loading />
  if (error) return <ErrorBox error={error} />

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Detection rules</h1>
          <p className="muted">Each rule is a PL/pgSQL function in the database. Click "View SQL" to read the exact query.</p>
        </div>
        {isAdmin && <button className="btn btn-primary" onClick={runAll} disabled={running}>
          {running ? 'Running…' : 'Run all rules now'}</button>}
      </header>

      {actionError && <ErrorBox error={actionError} />}
      {runResult && (
        <div className="banner">
          Ran {runResult.length} rules: {runResult.reduce((s, r) => s + r.new_alerts, 0)} new alerts in{' '}
          {runResult.reduce((s, r) => s + r.duration_ms, 0)} ms.
        </div>
      )}

      <div className="stack">
        {data?.map((r) => (
          <Card key={r.id} className={r.enabled ? '' : 'disabled'}>
            <div className="rule">
              <div className="rule-main">
                <div className="row gap">
                  <span className="muted small">default</span>
                  <SeverityBadge severity={r.severity} />
                  <h2 className="rule-name">{r.name}</h2>
                  <a className="mitre" href={mitreUrl(r.mitre_technique)} target="_blank" rel="noreferrer">
                    MITRE {r.mitre_technique}</a>
                  {!r.enabled && <span className="badge">Disabled</span>}
                </div>
                <p>{r.description}</p>
                <div className="rule-stats muted small">
                  <Link className="link" to={`/alerts?rule=${r.slug}`}>{r.total_alerts} alerts</Link>
                  <span>{r.open_alerts} open</span>
                  <span>{r.false_positives} false positives</span>
                  <span title="Of the alerts analysts closed, the % that were real">
                    Precision {r.precision_pct == null ? 'n/a' : `${r.precision_pct}%`}</span>
                  <span>Last run {r.last_run_at ? `${fmtTime(r.last_run_at)} (${r.last_run_ms} ms)` : 'never'}</span>
                </div>
              </div>
              <div className="rule-actions">
                <button className="btn" onClick={() => toggleSql(r.id)}>{sql[r.id] ? 'Hide SQL' : 'View SQL'}</button>
                {isAdmin && <button className="btn btn-ghost" onClick={() => toggleEnabled(r)}>
                  {r.enabled ? 'Disable' : 'Enable'}</button>}
              </div>
            </div>
            {sql[r.id] && <pre className="code">{sql[r.id]}</pre>}
          </Card>
        ))}
      </div>
    </div>
  )
}
