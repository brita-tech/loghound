import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Card, Empty, ErrorBox, IpLink, Loading, Pagination, SeverityBadge, StatusBadge } from '../components/ui'
import { qs, type AlertRow } from '../lib/api'
import { fmtDuration, fmtNum, fmtTime } from '../lib/format'
import { useApi } from '../lib/hooks'

interface AlertPage { items: AlertRow[]; total: number; page: number; page_size: number }
interface RuleOption { slug: string; name: string }

export default function Alerts() {
  // Filters live in the URL, so a filtered view can be bookmarked or shared.
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const filters = {
    status: params.get('status') ?? '',
    severity: params.get('severity') ?? '',
    rule: params.get('rule') ?? '',
    ip: params.get('ip') ?? '',
    sort: params.get('sort') ?? 'severity',
    page: Number(params.get('page') ?? 1),
  }
  const { data, error, loading } = useApi<AlertPage>(`/alerts${qs({ ...filters, page_size: 25 })}`)
  const rules = useApi<RuleOption[]>('/rules')

  function set(key: string, value: string) {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    if (key !== 'page') next.delete('page')
    setParams(next)
  }

  return (
    <div className="page">
      <header className="page-head"><h1>Alerts</h1></header>

      <div className="filters">
        <select value={filters.status} onChange={(e) => set('status', e.target.value)} aria-label="Status">
          <option value="">Any status</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
        </select>
        <select value={filters.severity} onChange={(e) => set('severity', e.target.value)} aria-label="Severity">
          <option value="">Any severity</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select value={filters.rule} onChange={(e) => set('rule', e.target.value)} aria-label="Rule">
          <option value="">Any rule</option>
          {rules.data?.map((r) => <option key={r.slug} value={r.slug}>{r.name}</option>)}
        </select>
        <select value={filters.sort} onChange={(e) => set('sort', e.target.value)} aria-label="Sort">
          <option value="severity">Sort: severity</option>
          <option value="newest">Sort: newest</option>
          <option value="events">Sort: most events</option>
        </select>
        {filters.ip && <button className="btn btn-ghost" onClick={() => set('ip', '')}>IP {filters.ip} ✕</button>}
      </div>

      <Card>
        {loading && !data ? <Loading /> : error ? <ErrorBox error={error} /> : !data?.items.length ? (
          <Empty>No alerts match these filters.</Empty>
        ) : (
          <>
            <table className="table clickable">
              <thead>
                <tr>
                  <th>Severity</th><th>Rule</th><th>Source</th><th>First seen</th>
                  <th>Duration</th><th className="num">Events</th><th>Status</th><th>Assignee</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr key={a.id} onClick={() => navigate(`/alerts/${a.id}`)}>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td><Link className="link" to={`/alerts/${a.id}`} onClick={(e) => e.stopPropagation()}>{a.rule_name}</Link>
                      <div className="muted small">{a.mitre_technique}</div></td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <IpLink ip={a.src_ip} />
                      {a.username && <div className="muted small">user: {a.username}</div>}
                    </td>
                    <td>{fmtTime(a.first_seen)}</td>
                    <td>{fmtDuration(a.first_seen, a.last_seen)}</td>
                    <td className="num">{fmtNum(a.event_count)}</td>
                    <td><StatusBadge status={a.status} /></td>
                    <td>{a.assigned_to ?? <span className="muted">-</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pagination page={data.page} pageSize={data.page_size} total={data.total}
                        onPage={(p) => set('page', String(p))} />
          </>
        )}
      </Card>
    </div>
  )
}
