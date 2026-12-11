import { Link } from 'react-router-dom'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, Line, LineChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import { AbuseBadge } from '../components/Intel'
import { Card, Empty, ErrorBox, IpLink, Kpi, Loading, RiskBar, SeverityBadge, StatusBadge } from '../components/ui'
import type { AlertStatus, Severity } from '../lib/api'
import { fmtCompact, fmtDay, fmtLocation, fmtNum, fmtTime, humanize, mitreUrl, timeAgo } from '../lib/format'
import { useApi } from '../lib/hooks'

interface Overview {
  kpis: {
    total_events: number; unique_ips: number; open_alerts: number; critical_open: number
    high_risk_ips: number; known_bad_ips: number; auth_failure_pct: number | null; latest_event: string | null
  }
  timeline: { hour: string; auth_success: number; auth_failure: number; honeypot_logins: number; http_requests: number; alerts: number }[]
  by_severity: { severity: Severity; count: number }[]
  by_rule: { slug: string; name: string; mitre_technique: string; severity: Severity; count: number }[]
  top_ips: { ip: string; risk_score: number; total_events: number; alert_count: number; abuse_confidence: number | null; city: string | null; country_code: string | null }[]
  countries: { country_code: string; city: string | null; alerts: number; ips: number }[]
  recent_alerts: { id: number; rule_name: string; severity: Severity; src_ip: string | null; username: string | null; status: AlertStatus; first_seen: string }[]
}

// Chart tokens (dark surface). Series colors are categorical slots 1 & 2;
// severity uses the reserved status palette - never reused for series.
const C = {
  grid: '#1e1e24', axis: '#8d8d98', surface: '#131316',
  // validated pair (dataviz validator, dark mode): violet + magenta, CVD-safe
  series1: '#8b5cf6', series2: '#e24d8b',
  sev: { critical: '#dc3c3d', high: '#f18a59', medium: '#fbb315', low: '#6b7280' } as Record<Severity, string>,
}
const axisProps = { stroke: C.axis, fontSize: 12, tickLine: false, axisLine: false }
const tooltipStyle = {
  contentStyle: { background: '#24242b', border: 'none', borderRadius: 0, fontSize: 13, fontFamily: 'IBM Plex Sans, sans-serif' },
  labelStyle: { color: '#efefef' }, itemStyle: { color: '#efefef' },
}

export default function Dashboard() {
  const { data, error, loading } = useApi<Overview>('/stats/overview')
  if (loading && !data) return <Loading />
  if (error) return <ErrorBox error={error} />
  if (!data) return null
  const k = data.kpis

  return (
    <div className="page">
      <header className="page-head">
        <h1>Security overview</h1>
        <span className="muted">Latest event {k.latest_event ? timeAgo(k.latest_event) : 'never'}</span>
      </header>

      <div className="kpi-row">
        <Kpi label="Events analyzed" value={fmtCompact(k.total_events)} hint={fmtNum(k.total_events)} />
        <Kpi label="Unique source IPs" value={fmtNum(k.unique_ips)} />
        <Kpi label="Open alerts" value={fmtNum(k.open_alerts)} tone={k.open_alerts ? 'serious' : undefined} />
        <Kpi label="Critical open" value={fmtNum(k.critical_open)} tone={k.critical_open ? 'critical' : undefined}
             hint={k.critical_open ? <Link className="link" to="/alerts?severity=critical">Review now</Link> : 'None'} />
        <Kpi label="High-risk IPs" value={fmtNum(k.high_risk_ips)} hint="Risk score 50 or higher" />
        <Kpi label="Known-bad IPs" value={fmtNum(k.known_bad_ips)} hint="AbuseIPDB confidence 75%+" />
        <Kpi label="SSH login failure rate" value={k.auth_failure_pct == null ? '\u2013' : `${k.auth_failure_pct}%`}
             hint={k.auth_failure_pct == null ? 'No real SSH server logs loaded' : undefined} />
      </div>

      <div className="grid-2">
        <Card title="SSH & Telnet logins per hour">
          <ResponsiveContainer width="100%" height={240}>
            <LineChart data={data.timeline} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
              <CartesianGrid stroke={C.grid} vertical={false} />
              <XAxis dataKey="hour" tickFormatter={fmtDay} minTickGap={50} {...axisProps} />
              <YAxis allowDecimals={false} {...axisProps} />
              <Tooltip {...tooltipStyle} labelFormatter={(v) => fmtTime(String(v))} />
              <Legend iconType="plainline" wrapperStyle={{ fontSize: 13, color: C.axis }} />
              <Line type="monotone" dataKey="auth_failure" name="Failed" stroke={C.series2} strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="honeypot_logins" name="Honeypot logins" stroke={C.series1} strokeWidth={2} dot={false} />
              {/* real logins after failures matter most, but are rare: neutral + dashed so they read by pattern too */}
              <Line type="monotone" dataKey="auth_success" name="Successful (real server)" stroke={C.axis} strokeDasharray="4 3" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </Card>

        <Card title="Web requests per hour">
          {data.timeline.every((h) => h.http_requests === 0) ? (
            <Empty>No web server logs in this period. Upload an nginx or Apache access log to see traffic here.</Empty>
          ) : (
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart data={data.timeline} margin={{ top: 8, right: 12, left: -6, bottom: 0 }}>
              <CartesianGrid stroke={C.grid} vertical={false} />
              <XAxis dataKey="hour" tickFormatter={fmtDay} minTickGap={50} {...axisProps} />
              <YAxis tickFormatter={fmtCompact} {...axisProps} />
              <Tooltip {...tooltipStyle} labelFormatter={(v) => fmtTime(String(v))} />
              <Area type="monotone" dataKey="http_requests" name="Requests" stroke={C.series1}
                    strokeWidth={2} fill={C.series1} fillOpacity={0.15} />
            </AreaChart>
          </ResponsiveContainer>
          )}
        </Card>
      </div>

      <div className="grid-3">
        <Card title="Open alerts by severity">
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={data.by_severity} layout="vertical" margin={{ top: 4, right: 40, left: 8, bottom: 0 }}>
              <XAxis type="number" hide allowDecimals={false} />
              <YAxis type="category" dataKey="severity" tickFormatter={humanize} width={70} {...axisProps} />
              <Tooltip {...tooltipStyle} cursor={{ fill: '#ffffff06' }} formatter={(v) => [v, 'Open alerts']}
                       labelFormatter={(v) => humanize(String(v))} />
              <Bar dataKey="count" barSize={16} isAnimationActive={false}>
                <LabelList dataKey="count" position="right" fill="#efefef" fontSize={12} />
                {data.by_severity.map((s) => <Cell key={s.severity} fill={C.sev[s.severity]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </Card>

        <Card title="Alerts by detection rule">
          <table className="table compact">
            <tbody>
              {data.by_rule.map((r) => (
                <tr key={r.slug}>
                  <td><Link className="link" to={`/alerts?rule=${r.slug}`}>{r.name}</Link></td>
                  <td><a className="mitre" href={mitreUrl(r.mitre_technique)} target="_blank" rel="noreferrer">{r.mitre_technique}</a></td>
                  <td className="num">{r.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>

        <Card title="Where attacks come from">
          <table className="table compact">
            <tbody>
              {data.countries.map((c) => (
                <tr key={`${c.country_code}-${c.city}`}>
                  <td><span className="cc">{c.country_code}</span> {fmtLocation(c.city, c.country_code) ?? 'Unknown'}</td>
                  <td className="muted small">{c.ips} IP{c.ips === 1 ? '' : 's'}</td>
                  <td className="num">{c.alerts} alert{c.alerts === 1 ? '' : 's'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>

      <div className="grid-2">
        <Card title="Highest-risk IPs" actions={<Link className="link small" to="/ips">All IPs</Link>}>
          <table className="table">
            <thead><tr><th>IP</th><th>Location</th><th>Risk</th><th>Reputation</th><th className="num">Alerts</th></tr></thead>
            <tbody>
              {data.top_ips.map((ip) => (
                <tr key={ip.ip}>
                  <td><IpLink ip={ip.ip} /></td>
                  <td>{fmtLocation(ip.city, ip.country_code) ?? <span className="muted">Unknown</span>}</td>
                  <td><RiskBar score={ip.risk_score} /></td>
                  <td><AbuseBadge score={ip.abuse_confidence} /></td>
                  <td className="num">{ip.alert_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>

        <Card title="Latest alerts" actions={<Link className="link small" to="/alerts">All alerts</Link>}>
          <ul className="alert-feed">
            {data.recent_alerts.map((a) => (
              <li key={a.id}>
                <Link to={`/alerts/${a.id}`}>
                  <SeverityBadge severity={a.severity} />
                  <span className="feed-title">{a.rule_name}</span>
                  <span className="mono muted">{a.src_ip ?? a.username}</span>
                  <StatusBadge status={a.status} />
                  <span className="muted small">{fmtTime(a.first_seen)}</span>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  )
}
