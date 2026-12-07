import { useState, type FormEvent } from 'react'
import { Link, useParams } from 'react-router-dom'
import { IntelCard } from '../components/Intel'
import { AlertSource, Card, DetailsList, ErrorBox, IpLink, Loading, SeverityBadge, StatusBadge } from '../components/ui'
import { patch, post, type AlertRow, type AlertStatus, type EventRow, type Intel, type User } from '../lib/api'
import { EVENT_LABEL, STATUS_LABEL, fmtDuration, fmtNum, fmtTime, humanize, mitreUrl } from '../lib/format'
import { useApi } from '../lib/hooks'

interface AlertFull {
  alert: AlertRow & { details: Record<string, unknown>; rule_description: string; created_at: string
    severity_reason: string | null; intel_boosted: boolean; base_severity: AlertRow["severity"] }
  events: EventRow[]
  notes: { id: number; body: string; created_at: string; author: string }[]
  history: { action: string; details: Record<string, unknown>; created_at: string; actor: string | null }[]
  related: { id: number; rule_name: string; severity: AlertRow['severity']; status: AlertStatus; first_seen: string }[]
  intel: Intel | null
  ip_private: boolean | null
}

export default function AlertDetail() {
  const { id } = useParams()
  const { data, error, loading, setData, reload } = useApi<AlertFull>(`/alerts/${id}`)
  const users = useApi<User[]>('/users')
  const [note, setNote] = useState('')
  const [saving, setSaving] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  if (loading && !data) return <Loading />
  if (error) return <ErrorBox error={error} />
  if (!data) return null
  const a = data.alert

  async function update(body: { status?: AlertStatus; assigned_to?: string }) {
    setSaving(true)
    setActionError(null)
    try {
      setData(await patch<AlertFull>(`/alerts/${id}`, body))
    } catch (e) {
      setActionError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  async function addNote(e: FormEvent) {
    e.preventDefault()
    if (!note.trim()) return
    setSaving(true)
    try {
      await post(`/alerts/${id}/notes`, { body: note })
      setNote('')
      reload()
    } catch (err) {
      setActionError((err as Error).message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="page">
      <Link className="link small" to="/alerts">← All alerts</Link>
      <header className="page-head alert-head">
        <div>
          <div className="row gap">
            <SeverityBadge severity={a.severity} />
            {(a.severity_reason || a.intel_boosted) && (
              <span className="muted small" title="Severity is scored from what this attack did">
                {a.severity_reason}{a.intel_boosted && ` · raised from ${a.base_severity}: AbuseIPDB lists this IP as known-bad`}
              </span>
            )}
            <StatusBadge status={a.status} />
            <span className="muted">Alert #{a.id}</span>
          </div>
          <h1>{a.rule_name}{a.src_ip && <> from {a.is_network ? <span className="mono">{a.src_network}</span> : <IpLink ip={a.src_ip} />}</>}</h1>
          {a.is_network && (
            <p className="small">
              <AlertSource ip={a.src_ip} network={a.src_network} isNetwork ipCount={Number(a.details.attacking_ips) || undefined} />
            </p>
          )}
          <p className="muted">{a.rule_description}</p>
        </div>
      </header>

      <div className="grid-main-side">
        <div className="stack">
          <Card title="What happened">
            <dl className="details">
              <div><dt>First seen</dt><dd>{fmtTime(a.first_seen)}</dd></div>
              <div><dt>Last seen</dt><dd>{fmtTime(a.last_seen)}</dd></div>
              <div><dt>Duration</dt><dd>{fmtDuration(a.first_seen, a.last_seen)}</dd></div>
              <div><dt>Events</dt><dd>{fmtNum(a.event_count)}</dd></div>
              {a.username && <div><dt>User</dt><dd className="mono">{a.username}</dd></div>}
              <div><dt>MITRE ATT&amp;CK</dt><dd>
                <a className="link" href={mitreUrl(a.mitre_technique)} target="_blank" rel="noreferrer">{a.mitre_technique}</a>
              </dd></div>
            </dl>
            <DetailsList details={a.details} />
          </Card>

          <Card title={`Evidence (${data.events.length} log lines)`}>
            <div className="evidence">
              <table className="table compact">
                <thead><tr><th>Time</th><th>Type</th><th>IP</th><th>Raw log line</th></tr></thead>
                <tbody>
                  {data.events.map((e) => (
                    <tr key={e.id} className={`ev-${e.event_type}`}>
                      <td className="nowrap">{fmtTime(e.event_time)}</td>
                      <td className="nowrap">{EVENT_LABEL[e.event_type]}{e.http_status ? ` ${e.http_status}` : ''}</td>
                      <td><IpLink ip={e.src_ip} /></td>
                      <td className="mono raw">{e.raw}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>

        <div className="stack">
          {a.src_ip && (
            <IntelCard ip={a.src_ip} intel={data.intel} isPrivate={data.ip_private ?? false} compact
                       onChange={(intel) => setData({ ...data, intel })} />
          )}
          <Card title="Triage">
            <label className="field">
              Status
              <select value={a.status} disabled={saving}
                      onChange={(e) => update({ status: e.target.value as AlertStatus })}>
                {Object.entries(STATUS_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
            <label className="field">
              Assigned to
              <select value={a.assigned_to ?? ''} disabled={saving}
                      onChange={(e) => update({ assigned_to: e.target.value })}>
                <option value="">Unassigned</option>
                {users.data?.map((u) => <option key={u.id} value={u.username}>{u.username}</option>)}
              </select>
            </label>
            {actionError && <div className="state-error form-error">{actionError}</div>}
          </Card>

          <Card title="Notes">
            {data.notes.length === 0 && <p className="muted small">No notes yet.</p>}
            <ul className="notes">
              {data.notes.map((n) => (
                <li key={n.id}>
                  <div className="small muted">{n.author} · {fmtTime(n.created_at)}</div>
                  {/* rendered as text, never as HTML, so a note can't inject script (XSS) */}
                  <div className="note-body">{n.body}</div>
                </li>
              ))}
            </ul>
            <form onSubmit={addNote} className="stack-sm">
              <textarea rows={3} maxLength={5000} placeholder="Add a note: findings, actions taken…"
                        value={note} onChange={(e) => setNote(e.target.value)} />
              <button className="btn btn-primary" disabled={saving || !note.trim()}>Add note</button>
            </form>
          </Card>

          <Card title="History">
            <ul className="history">
              <li><span className="muted small">{fmtTime(a.created_at)}</span> Alert created by detection rule</li>
              {data.history.map((h, i) => (
                <li key={i}>
                  <span className="muted small">{fmtTime(h.created_at)}</span>{' '}
                  <b>{h.actor ?? 'system'}</b> {describe(h.action, h.details)}
                </li>
              ))}
            </ul>
          </Card>

          {data.related.length > 0 && (
            <Card title={a.is_network ? "Other alerts from this network" : "Other alerts from this IP"}>
              <ul className="alert-feed">
                {data.related.map((r) => (
                  <li key={r.id}><Link to={`/alerts/${r.id}`}>
                    <SeverityBadge severity={r.severity} /><span className="feed-title">{r.rule_name}</span>
                    <StatusBadge status={r.status} />
                  </Link></li>
                ))}
              </ul>
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}

function describe(action: string, d: Record<string, unknown>): string {
  switch (action) {
    case 'alert.status_changed': return `changed status ${STATUS_LABEL[String(d.from)]} → ${STATUS_LABEL[String(d.to)]}`
    case 'alert.assigned': return d.to ? `assigned to ${d.to}` : 'unassigned the alert'
    case 'alert.note_added': return 'added a note'
    default: return humanize(action)
  }
}
