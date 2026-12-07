import { useState } from 'react'
import { Card, ErrorBox, IpLink, Loading, RiskBar } from '../components/ui'
import { fmtNum, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface IpRow {
  ip: string; risk_score: number; total_events: number; auth_failures: number; auth_successes: number
  http_404s: number; distinct_users: number; alert_count: number; last_seen: string
  city: string | null; country_code: string | null
}

export default function Ips() {
  const [sort, setSort] = useState('risk')
  const [minRisk, setMinRisk] = useState(0)
  const { data, error, loading } = useApi<IpRow[]>(`/ips?sort=${sort}&min_risk=${minRisk}&limit=100`)

  return (
    <div className="page">
      <header className="page-head"><h1>IP addresses</h1></header>
      <div className="filters">
        <select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort">
          <option value="risk">Sort: risk score</option>
          <option value="events">Sort: most events</option>
          <option value="failures">Sort: most login failures</option>
          <option value="recent">Sort: most recent</option>
        </select>
        <select value={minRisk} onChange={(e) => setMinRisk(Number(e.target.value))} aria-label="Minimum risk">
          <option value={0}>Any risk</option>
          <option value={20}>Risk 20+</option>
          <option value={50}>Risk 50+</option>
        </select>
        <span className="muted small">Risk scores come from a materialized view, refreshed after each upload.</span>
      </div>
      <Card>
        {loading && !data ? <Loading /> : error ? <ErrorBox error={error} /> : (
          <table className="table">
            <thead>
              <tr>
                <th>IP</th><th>Location</th><th>Risk</th><th className="num">Alerts</th><th className="num">Events</th>
                <th className="num">Login failures</th><th className="num">Logins</th><th className="num">404s</th><th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {data?.map((r) => (
                <tr key={r.ip}>
                  <td><IpLink ip={r.ip} /></td>
                  <td>{r.city ? `${r.city}, ${r.country_code}` : <span className="muted">Unknown</span>}</td>
                  <td><RiskBar score={r.risk_score} /></td>
                  <td className="num">{r.alert_count}</td>
                  <td className="num">{fmtNum(r.total_events)}</td>
                  <td className="num">{fmtNum(r.auth_failures)}</td>
                  <td className="num">{fmtNum(r.auth_successes)}</td>
                  <td className="num">{fmtNum(r.http_404s)}</td>
                  <td className="nowrap">{fmtTime(r.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}
