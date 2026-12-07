import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { AlertSource, Card, Empty, ErrorBox, Loading, Pagination, SeverityBadge, StatusBadge } from '../components/ui'
import { patch, qs, type AlertRow, type AlertStatus } from '../lib/api'
import { STATUS_LABEL, fmtDuration, fmtNum, fmtTime } from '../lib/format'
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
  const { data, error, loading, reload } = useApi<AlertPage>(`/alerts${qs({ ...filters, page_size: 25 })}`)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkMsg, setBulkMsg] = useState<string | null>(null)

  // a new page or new filters = a new set of rows, so drop the old selection
  useEffect(() => setSelected(new Set()), [data])

  const pageIds = data?.items.map((a) => a.id) ?? []
  const allChecked = pageIds.length > 0 && pageIds.every((id) => selected.has(id))

  function toggle(id: number) {
    const next = new Set(selected)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    setSelected(next)
  }

  async function bulkSet(status: AlertStatus) {
    setBulkBusy(true)
    setBulkMsg(null)
    try {
      const r = await patch<{ updated: number[] }>('/alerts', { ids: [...selected], status })
      setBulkMsg(`${r.updated.length} alert${r.updated.length === 1 ? '' : 's'} marked ${STATUS_LABEL[status].toLowerCase()}.`)
      reload()
    } catch (e) {
      setBulkMsg((e as Error).message)
    } finally {
      setBulkBusy(false)
    }
  }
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

      {selected.size > 0 && (
        <div className="bulk-bar" role="region" aria-label="Bulk actions">
          <b>{selected.size} selected</b>
          <button className="btn" disabled={bulkBusy} onClick={() => bulkSet('investigating')}>Mark investigating</button>
          <button className="btn" disabled={bulkBusy} onClick={() => bulkSet('resolved')}>Mark resolved</button>
          <button className="btn" disabled={bulkBusy} onClick={() => bulkSet('false_positive')}>Mark false positive</button>
          <button className="btn btn-ghost" onClick={() => setSelected(new Set())}>Clear</button>
        </div>
      )}
      {bulkMsg && <div className="banner">{bulkMsg}</div>}

      <Card>
        {loading && !data ? <Loading /> : error ? <ErrorBox error={error} /> : !data?.items.length ? (
          <Empty>No alerts match these filters.</Empty>
        ) : (
          <>
            <table className="table clickable">
              <thead>
                <tr>
                  <th className="check">
                    <input type="checkbox" aria-label="Select all alerts on this page" checked={allChecked}
                           onChange={() => setSelected(allChecked ? new Set() : new Set(pageIds))} />
                  </th>
                  <th>Severity</th><th>Rule</th><th>Source</th><th>First seen</th>
                  <th>Duration</th><th className="num">Events</th><th>Status</th><th>Assignee</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((a) => (
                  <tr key={a.id} onClick={() => navigate(`/alerts/${a.id}`)}
                      className={selected.has(a.id) ? 'selected' : ''}>
                    <td className="check" onClick={(e) => e.stopPropagation()}>
                      <input type="checkbox" aria-label={`Select alert ${a.id}`}
                             checked={selected.has(a.id)} onChange={() => toggle(a.id)} />
                    </td>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td><Link className="link" to={`/alerts/${a.id}`} onClick={(e) => e.stopPropagation()}>{a.rule_name}</Link>
                      <div className="muted small">{a.mitre_technique}</div></td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <AlertSource ip={a.src_ip} network={a.src_network} isNetwork={a.is_network} ipCount={a.ip_count ?? undefined} />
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
