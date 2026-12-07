import { useState } from 'react'
import { AbuseBadge } from '../components/Intel'
import { Card, ErrorBox, IpLink, Loading, RiskBar } from '../components/ui'
import { post } from '../lib/api'
import { useAuth } from '../lib/auth'
import { fmtLocation, fmtNum, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface IpRow {
  ip: string; risk_score: number; total_events: number; auth_failures: number; auth_successes: number
  http_404s: number; distinct_users: number; alert_count: number; last_seen: string
  abuse_confidence: number | null; city: string | null; country_code: string | null
}
interface IntelStatus { configured: boolean; checks_today: number; daily_budget: number; cached_ips: number; known_bad: number }
interface EnrichResult { checked: { ip: string }[]; skipped_private: number; errors: string[]; checks_today: number; daily_budget: number }

export default function Ips() {
  const { user } = useAuth()
  const [sort, setSort] = useState('risk')
  const [minRisk, setMinRisk] = useState(0)
  const { data, error, loading, reload } = useApi<IpRow[]>(`/ips?sort=${sort}&min_risk=${minRisk}&limit=100`)
  const status = useApi<IntelStatus>('/intel/status')
  const [enriching, setEnriching] = useState(false)
  const [enrichMsg, setEnrichMsg] = useState<string | null>(null)

  async function enrich() {
    setEnriching(true)
    setEnrichMsg(null)
    try {
      const r = await post<EnrichResult>('/intel/enrich?limit=25', {})
      setEnrichMsg(`Checked ${r.checked.length} IPs against AbuseIPDB (${r.checks_today}/${r.daily_budget} lookups used today).`
        + (r.errors.length ? ` ${r.errors[0]}` : ''))
      reload()
      status.reload()
    } catch (e) {
      setEnrichMsg((e as Error).message)
    } finally {
      setEnriching(false)
    }
  }

  const s = status.data
  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>IP addresses</h1>
          <p className="muted small">
            Risk scores combine local activity with AbuseIPDB reputation, refreshed after each upload.
            {s && (s.configured
              ? ` Threat intel: ${fmtNum(s.cached_ips)} IPs checked, ${fmtNum(s.known_bad)} known bad, ${s.checks_today}/${s.daily_budget} lookups used today.`
              : ' Threat intel is off (no ABUSEIPDB_API_KEY in .env).')}
          </p>
        </div>
        {user?.role === 'admin' && s?.configured && (
          <button className="btn btn-primary" onClick={enrich} disabled={enriching}>
            {enriching ? 'Checking…' : 'Check top 25 alert IPs'}
          </button>
        )}
      </header>
      {enrichMsg && <div className="banner">{enrichMsg}</div>}

      <div className="filters">
        <select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort">
          <option value="risk">Sort: risk score</option>
          <option value="abuse">Sort: AbuseIPDB reputation</option>
          <option value="events">Sort: most events</option>
          <option value="failures">Sort: most login failures</option>
          <option value="recent">Sort: most recent</option>
        </select>
        <select value={minRisk} onChange={(e) => setMinRisk(Number(e.target.value))} aria-label="Minimum risk">
          <option value={0}>Any risk</option>
          <option value={20}>Risk 20+</option>
          <option value={50}>Risk 50+</option>
        </select>
      </div>
      <Card>
        {loading && !data ? <Loading /> : error ? <ErrorBox error={error} /> : (
          <table className="table">
            <thead>
              <tr>
                <th>IP</th><th>Location</th><th>Risk</th><th>Reputation</th><th className="num">Alerts</th>
                <th className="num">Events</th><th className="num">Login failures</th><th className="num">Logins</th>
                <th className="num">404s</th><th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {data?.map((r) => (
                <tr key={r.ip}>
                  <td><IpLink ip={r.ip} /></td>
                  <td>{fmtLocation(r.city, r.country_code) ?? <span className="muted">Unknown</span>}</td>
                  <td><RiskBar score={r.risk_score} /></td>
                  <td><AbuseBadge score={r.abuse_confidence} /></td>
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
