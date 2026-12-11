import { Link, useParams } from 'react-router-dom'
import { IntelCard } from '../components/Intel'
import { Card, ErrorBox, Kpi, Loading, RiskBar, SeverityBadge, StatusBadge } from '../components/ui'
import type { AlertStatus, Intel, Severity } from '../lib/api'
import { qs } from '../lib/api'
import { EVENT_LABEL, fmtLocation, fmtNum, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface Profile {
  profile: {
    ip: string; risk_score: number; total_events: number; auth_failures: number; auth_successes: number
    http_404s: number; distinct_users: number; alert_count: number; first_seen: string; last_seen: string
  }
  geo: { country_code: string; city: string | null } | null
  intel: Intel | null
  private: boolean
  alerts: { id: number; rule_name: string; severity: Severity; status: AlertStatus; first_seen: string; event_count: number }[]
  heatmap: { dow: number; hour: number; count: number }[]
  breakdown: { event_type: string; count: number; pct: number }[]
  usernames: { username: string; attempts: number; successes: number }[]
  paths: { path: string; hits: number; last_status: number }[]
  commands: { command: string; times: number; first_seen: string }[]
  passwords: { password: string; attempts: number }[]
}

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
// Sequential single-hue (violet) ramp. On a dark surface, low values sit near the surface
// (deep violet) and high values get brighter.
const RAMP = ['#2e1065', '#4c1d95', '#6d28d9', '#8b5cf6', '#a78bfa', '#c4b5fd']

export default function IpProfile() {
  const { ip } = useParams()
  const { data, error, loading, setData } = useApi<Profile>(`/ips/${encodeURIComponent(ip ?? '')}`)
  if (loading && !data) return <Loading />
  if (error) return <ErrorBox error={error} />
  if (!data) return null
  const p = data.profile

  const max = Math.max(1, ...data.heatmap.map((h) => h.count))
  const cell = new Map(data.heatmap.map((h) => [`${h.dow}-${h.hour}`, h.count]))

  return (
    <div className="page">
      <Link className="link small" to="/ips">← All IPs</Link>
      <header className="page-head">
        <div>
          <h1 className="mono">{p.ip}</h1>
          <span className="muted">{fmtLocation(data.geo?.city, data.geo?.country_code ?? data.intel?.country_code) ?? 'Location unknown'}
            {' · '}active {fmtTime(p.first_seen)} → {fmtTime(p.last_seen)}</span>
        </div>
        <div className="row gap">
          <Link className="btn" to={`/events${qs({ ip: p.ip })}`}>View all events</Link>
        </div>
      </header>

      <div className="kpi-row">
        <Kpi label="Risk score" value={<RiskBar score={p.risk_score} />} />
        <Kpi label="Alerts" value={p.alert_count} tone={p.alert_count ? 'serious' : undefined} />
        <Kpi label="Events" value={fmtNum(p.total_events)} />
        <Kpi label="Login failures" value={fmtNum(p.auth_failures)} />
        <Kpi label="Successful logins" value={fmtNum(p.auth_successes)}
             tone={p.auth_successes && p.auth_failures > 20 ? 'critical' : undefined} />
        <Kpi label="Usernames tried" value={fmtNum(p.distinct_users)} />
      </div>

      <div className="grid-main-side">
        <div className="stack">
          <Card title="Activity by day and hour (UTC)">
            <div className="heatmap" role="img" aria-label="Event count by weekday and hour">
              <div />
              {Array.from({ length: 24 }, (_, h) => <div key={h} className="hm-hour">{h % 3 === 0 ? h : ''}</div>)}
              {DAYS.map((d, di) => (
                <div key={d} style={{ display: 'contents' }}>
                  <div className="hm-day">{d}</div>
                  {Array.from({ length: 24 }, (_, h) => {
                    const n = cell.get(`${di + 1}-${h}`) ?? 0
                    const step = n === 0 ? -1 : Math.min(RAMP.length - 1, Math.floor((n / max) * RAMP.length))
                    return <div key={h} className="hm-cell" title={`${d} ${h}:00 - ${n} events`}
                                style={{ background: step < 0 ? undefined : RAMP[step] }} />
                  })}
                </div>
              ))}
            </div>
            <div className="hm-legend muted small">
              Fewer <span className="hm-swatches">{RAMP.map((c) => <i key={c} style={{ background: c }} />)}</span> More
              (max {fmtNum(max)} per hour)
            </div>
          </Card>

          <div className="grid-2">
            <Card title="Usernames tried">
              {data.usernames.length === 0 ? <p className="muted small">No SSH activity.</p> : (
                <table className="table compact">
                  <thead><tr><th>Username</th><th className="num">Attempts</th><th className="num">Succeeded</th></tr></thead>
                  <tbody>{data.usernames.map((u) => (
                    <tr key={u.username}><td className="mono">{u.username}</td><td className="num">{u.attempts}</td>
                      <td className={`num ${u.successes ? 'text-critical' : ''}`}>{u.successes}</td></tr>
                  ))}</tbody>
                </table>
              )}
            </Card>
            <Card title="Top requested paths">
              {data.paths.length === 0 ? <p className="muted small">No web activity.</p> : (
                <table className="table compact">
                  <thead><tr><th>Path</th><th className="num">Hits</th><th className="num">Status</th></tr></thead>
                  <tbody>{data.paths.map((x) => (
                    <tr key={x.path}><td className="mono truncate">{x.path}</td><td className="num">{x.hits}</td>
                      <td className="num">{x.last_status}</td></tr>
                  ))}</tbody>
                </table>
              )}
            </Card>
          </div>

          {data.commands.length > 0 && (
            <Card title="What it typed in the honeypot (in order)"
                  actions={<Link className="link small" to={`/sessions?activity=all&ip=${data.profile.ip}`}>Replay its sessions →</Link>}>
              <ol className="commands">
                {data.commands.map((c) => (
                  <li key={c.command}>
                    {/* attacker-controlled text: rendered as text, never as HTML */}
                    <code>{c.command}</code>
                    {c.times > 1 && <span className="muted small"> ×{c.times}</span>}
                  </li>
                ))}
              </ol>
            </Card>
          )}
          {data.passwords.length > 0 && (
            <Card title="Passwords it tried">
              <div className="pw-list">
                {data.passwords.map((p) => (
                  <span key={p.password} className="badge mono">{p.password || '(empty)'} · {p.attempts}</span>
                ))}
              </div>
            </Card>
          )}
        </div>

        <div className="stack">
          <IntelCard ip={p.ip} intel={data.intel} isPrivate={data.private}
                     onChange={(intel) => setData({ ...data, intel })} />
          <Card title="Alerts">
            {data.alerts.length === 0 ? <p className="muted small">No alerts for this IP.</p> : (
              <ul className="alert-feed">
                {data.alerts.map((a) => (
                  <li key={a.id}><Link to={`/alerts/${a.id}`}>
                    <SeverityBadge severity={a.severity} /><span className="feed-title">{a.rule_name}</span>
                    <StatusBadge status={a.status} />
                  </Link></li>
                ))}
              </ul>
            )}
          </Card>
          <Card title="Event types">
            <table className="table compact">
              <tbody>{data.breakdown.map((b) => (
                <tr key={b.event_type}><td>{EVENT_LABEL[b.event_type]}</td>
                  <td className="num">{fmtNum(b.count)}</td><td className="num muted">{b.pct}%</td></tr>
              ))}</tbody>
            </table>
          </Card>
        </div>
      </div>
    </div>
  )
}
